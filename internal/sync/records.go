package sync

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/registry"
	"github.com/Ohgwen/on-netreg/internal/settings"
	"github.com/Ohgwen/on-netreg/internal/technitium"
)

// RecordsReport summarizes a RepairRecords run.
type RecordsReport struct {
	// Checked is how many published address records were compared against
	// Technitium's live state.
	Checked int
	// Fixed lists the "name -> ip" records that were recreated because
	// Technitium didn't have them (or had the wrong value).
	Fixed []string
	// Errors lists lookups or writes that failed.
	Errors []string
}

// RepairRecords recreates any address (A) record that netreg believes it
// has already published but that Technitium's live state doesn't actually
// hold -- the gap Reconcile itself can't see, since it only compares
// against netreg's own last-known state, never the DNS server's. A record
// deleted or changed outside netreg (by hand, a zone rebuild, ...) would
// otherwise stay "synced" forever with nothing to notice or fix it. A run
// over a healthy zone makes no changes.
func (e *Engine) RepairRecords(ctx context.Context) (RecordsReport, error) {
	e.runMu.Lock()
	defer e.runMu.Unlock()

	var report RecordsReport

	dnsCfg, err := settings.LoadTechnitium(e.DB, e.SecretKey)
	if err != nil {
		return report, fmt.Errorf("loading technitium settings: %w", err)
	}
	dns := e.NewDNSClient(dnsCfg)

	var devices []db.Device
	if err := e.DB.Where("dns_record_synced = ? AND excluded = ? AND identity_id IS NULL", true, false).Find(&devices).Error; err != nil {
		return report, fmt.Errorf("loading devices: %w", err)
	}
	for _, d := range devices {
		if !registry.HasValidIP(d.IPAddress) || d.Hostname == "" || d.Zone == "" {
			continue
		}
		e.repairOne(ctx, dns, dnsCfg, d.MAC, d.Hostname, d.Zone, d.IPAddress, &report)
	}

	var identities []db.Identity
	if err := e.DB.Where("dns_record_synced = ?", true).Find(&identities).Error; err != nil {
		return report, fmt.Errorf("loading identities: %w", err)
	}
	for _, i := range identities {
		if !registry.HasValidIP(i.IPAddress) || i.SyncedHostname == "" || i.Zone == "" {
			continue
		}
		e.repairOne(ctx, dns, dnsCfg, "", i.SyncedHostname, i.Zone, i.IPAddress, &report)
	}

	return report, nil
}

// RepairDeviceRecord checks and, if needed, recreates the single address
// record for the device identified by mac, the same way RepairRecords does
// for every synced device. Used by the per-device "repair" action so an
// admin who's noticed one missing record doesn't have to wait on, or
// trigger, a full sweep.
func (e *Engine) RepairDeviceRecord(ctx context.Context, mac string) error {
	e.runMu.Lock()
	defer e.runMu.Unlock()

	var dev db.Device
	if err := e.DB.Where("mac = ?", mac).First(&dev).Error; err != nil {
		return fmt.Errorf("loading device: %w", err)
	}
	if !dev.DNSRecordSynced || dev.Excluded || dev.IdentityID != nil {
		return fmt.Errorf("device has no published DNS record to repair")
	}
	if !registry.HasValidIP(dev.IPAddress) || dev.Hostname == "" || dev.Zone == "" {
		return fmt.Errorf("device has no address record to repair")
	}

	dnsCfg, err := settings.LoadTechnitium(e.DB, e.SecretKey)
	if err != nil {
		return fmt.Errorf("loading technitium settings: %w", err)
	}
	dns := e.NewDNSClient(dnsCfg)

	var report RecordsReport
	e.repairOne(ctx, dns, dnsCfg, dev.MAC, dev.Hostname, dev.Zone, dev.IPAddress, &report)
	if len(report.Errors) > 0 {
		return fmt.Errorf("%s", strings.Join(report.Errors, "; "))
	}
	if len(report.Fixed) == 0 {
		return ErrNothingToRepair
	}
	return nil
}

// ErrNothingToRepair is returned by RepairDeviceRecord when the record
// already matched -- not a failure, just nothing for the caller to report
// as fixed.
var ErrNothingToRepair = fmt.Errorf("record already matches, nothing to repair")

// repairOne checks the single address record at hostname.zone against
// Technitium's live state, recreating it if missing or pointed at the
// wrong address, and appends the outcome to report.
func (e *Engine) repairOne(ctx context.Context, dns DNSClient, dnsCfg config.TechnitiumConfig, mac, hostname, zone, ip string, report *RecordsReport) {
	report.Checked++
	name := fqdn(hostname, zone)

	records, err := dns.GetRecords(ctx, name, zone, false)
	if err != nil && !technitium.IsNoZoneError(err) {
		report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", name, err))
		return
	}

	for _, rec := range records {
		if strings.EqualFold(rec.Type, "A") && strings.EqualFold(strings.TrimSuffix(rec.Name, "."), name) {
			if ipVal, ok := rec.RData["ipAddress"].(string); ok && ipVal == ip {
				return // already correct, nothing to do
			}
		}
	}

	err = dns.AddRecord(ctx, technitium.AddRecordRequest{
		Domain:        name,
		Zone:          zone,
		Type:          "A",
		TTL:           dnsCfg.TTL,
		IPAddress:     ip,
		Overwrite:     true,
		PTR:           dnsCfg.CreatePTR,
		CreatePTRZone: dnsCfg.CreatePTR,
	})
	e.repairEvent(mac, name, ip, err)
	if err != nil {
		report.Errors = append(report.Errors, fmt.Sprintf("%s -> %s: %v", name, ip, err))
		return
	}
	report.Fixed = append(report.Fixed, name+" -> "+ip)
}

func (e *Engine) repairEvent(mac, name, ip string, applyErr error) {
	detail := fmt.Sprintf("recreated %s -> %s", name, ip)
	if applyErr != nil {
		e.Logger.Error("failed to repair DNS record", "mac", mac, "name", name, "ip", ip, "error", applyErr)
		detail += ": " + applyErr.Error()
	} else {
		e.Logger.Info("repaired DNS record", "mac", mac, "name", name, "ip", ip)
	}
	event := db.SyncEvent{
		MAC:       mac,
		Action:    db.SyncEventRepair,
		Detail:    detail,
		Success:   applyErr == nil,
		Actor:     db.SystemActor,
		CreatedAt: time.Now(),
	}
	if err := e.DB.Create(&event).Error; err != nil {
		e.Logger.Error("failed to record sync event", "error", err)
	}
}
