// Package handlers implements the authenticated dashboard: viewing devices,
// editing hostname overrides, excluding devices from DNS sync, forgetting
// devices, triggering a manual sync, viewing the sync/audit log, and (in
// settings.go) the admin-only connection Settings pages.
package handlers

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/directory"
	"github.com/Ohgwen/on-netreg/internal/macaddr"
	netsync "github.com/Ohgwen/on-netreg/internal/sync"
	"github.com/Ohgwen/on-netreg/internal/technitium"
)

// deviceView pairs a Device with the name of the Identity it belongs to (if
// any), so the dashboard/device pages can show "part of <identity>" instead
// of the device's own (intentionally unsynced) DNS status.
type deviceView struct {
	db.Device
	IdentityName string
	// ControllerName is the UniFi console the device was last seen on; blank
	// for a pre-registered device no console has reported yet.
	ControllerName string
	// Network is the network the device's address places it on (see
	// registry.NetworkMatcher); zero when no known subnet contains it.
	Network db.UnifiNetwork
	// PrivateMAC reports whether this device's MAC address is locally
	// administered (a randomized "private" address), computed fresh from
	// the MAC on every render so it applies to devices tracked before this
	// check existed too, not just newly-created ones.
	PrivateMAC bool
}

func newDeviceView(d db.Device, identityName string) deviceView {
	return deviceView{
		Device:       d,
		IdentityName: identityName,
		PrivateMAC:   macaddr.IsPrivate(d.MAC),
	}
}

// Engine is the subset of sync.Engine the handlers depend on.
type Engine interface {
	RunOnce(ctx context.Context) error
	// Kick asks for a sync cycle as soon as possible without waiting for
	// it, so a change made in the UI reaches DNS within seconds.
	Kick()
	RepairPTRs(ctx context.Context) (netsync.PTRReport, error)
	RepairRecords(ctx context.Context) (netsync.RecordsReport, error)
	RepairDeviceRecord(ctx context.Context, mac string) error
}

// DNSClient is the subset of the Technitium client used to remove a
// forgotten device's record immediately rather than waiting on the next
// sync cycle's delete-on-absence logic.
type DNSClient interface {
	DeleteRecord(ctx context.Context, r technitium.DeleteRecordRequest) error
	ListZones(ctx context.Context) ([]technitium.ZoneInfo, error)
	GetRecords(ctx context.Context, domain, zone string, listZone bool) ([]technitium.DNSRecord, error)
}

// DNSClientFactory builds a DNSClient from the Technitium connection
// currently stored in the DB, so it always reflects the latest Settings
// edits rather than what was configured at process start.
type DNSClientFactory func(ctx context.Context) (DNSClient, error)

// UnifiWriter is the subset of the UniFi client used to write a device's
// settings back to its controller: its DHCP reservation (fixed IP) and its
// client alias.
type UnifiWriter interface {
	SetFixedIP(ctx context.Context, mac, ip, networkID string) error
	ClearFixedIP(ctx context.Context, mac string) error
	SetName(ctx context.Context, mac, name string) error
}

// UnifiWriterFactory builds a UnifiWriter for the UniFi controller with the
// given ID, from the connection currently stored in the DB.
type UnifiWriterFactory func(ctx context.Context, controllerID uint) (UnifiWriter, error)

type Handlers struct {
	DB          *gorm.DB
	Engine      Engine
	DNS         DNSClientFactory
	Unifi       UnifiWriterFactory
	Pages       map[string]*template.Template
	Logger      *slog.Logger
	CurrentUser func(*http.Request) string
	IsAdmin     func(*http.Request) bool
	// Directory is the LDAP user directory devices can be assigned to;
	// nil when LDAP isn't configured (owner assignment is then disabled).
	Directory directory.Directory
}

type pageData struct {
	Title   string
	User    string
	IsAdmin bool
	Flash   string

	Devices []deviceView
	Events  []db.SyncEvent

	// device.html
	Device  deviceView
	Aliases []aliasView

	// dashboard.html filters
	Search            string
	FilterNetwork     string
	FilterConsole     string
	Consoles          []db.UnifiController
	FilterZone        string
	FilterCreatedFrom string
	FilterCreatedTo   string
	FilterSeenFrom    string
	FilterSeenTo      string
	Networks          []db.UnifiNetwork
	DeviceZones       []string

	// device.html: the device's live DNS records, as Technitium has them
	DNSRecords        []deviceRecord
	DNSRecordsError   string
	RecordNeedsRepair bool

	// events.html filters
	Actors      []string
	FilterMAC   string
	FilterActor string

	// settings_*.html
	AppSettings     db.AppSettings
	ControllerViews []controllerView
	ZoneNames       []string
	TechSettings    db.TechnitiumSettings
	Zones           []technitium.ZoneInfo

	// register.html / owner assignment
	LDAPEnabled bool
	FormMAC     string
	FormHost    string
	FormOwner   string
	FormZone    string
	FormOS      string
	FormDesc    string
	FormMode    string
	FormIP      string
	RegZones    []string
	FormError   string

	// settings_networks.html / settings_network.html
	NetworkViews []networkView
	NetworkPage  networkPage

	// settings_identities.html
	IdentityViews []identityView
	UnclaimedMACs []string

	// settings_api_keys.html
	APIKeys []db.APIKey
}

// Routes returns the authenticated dashboard's routes. Callers are
// responsible for wrapping this with auth middleware.
func (h *Handlers) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.dashboard)
	mux.HandleFunc("GET /events", h.events)
	mux.HandleFunc("POST /sync", h.triggerSync)
	mux.HandleFunc("POST /sync/ptr", h.repairPTRs)
	mux.HandleFunc("POST /sync/records", h.repairRecords)
	mux.HandleFunc("GET /devices/{id}", h.deviceDetail)
	mux.HandleFunc("POST /devices/{id}/repair", h.repairDeviceRecord)
	mux.HandleFunc("POST /devices/{id}/override", h.setOverride)
	mux.HandleFunc("POST /devices/{id}/addressing", h.setAddressing)
	mux.HandleFunc("POST /devices/{id}/push-name", h.pushName)
	mux.HandleFunc("POST /devices/{id}/exclude", h.toggleExclude)
	mux.HandleFunc("POST /devices/{id}/managed", h.toggleManaged)
	mux.HandleFunc("POST /devices/{id}/forget", h.forgetDevice)
	mux.HandleFunc("POST /devices/bulk", h.bulkAction)
	h.registerRoutes(mux)
	h.aliasRoutes(mux)
	return mux
}

func (h *Handlers) render(w http.ResponseWriter, r *http.Request, page string, data pageData) {
	data.User = h.CurrentUser(r)
	data.IsAdmin = h.IsAdmin(r)
	data.LDAPEnabled = h.Directory != nil
	tmpl, ok := h.Pages[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		h.Logger.Error("rendering template", "page", page, "error", err)
	}
}

// logAudit records an admin-driven action taken from the dashboard, so it
// shows up in the same unified audit log the sync engine writes to.
func (h *Handlers) logAudit(r *http.Request, mac string, action db.SyncEventAction, detail string, success bool) {
	writeAuditEvent(h.DB, h.Logger, mac, h.CurrentUser(r), action, detail, success)
}

func writeAuditEvent(gdb *gorm.DB, logger *slog.Logger, mac, actor string, action db.SyncEventAction, detail string, success bool) {
	if actor == "" {
		actor = db.SystemActor
	}
	event := db.SyncEvent{
		MAC:       mac,
		Action:    action,
		Detail:    detail,
		Success:   success,
		Actor:     actor,
		CreatedAt: time.Now(),
	}
	if err := gdb.Create(&event).Error; err != nil {
		logger.Error("failed to record audit event", "error", err)
	}
}

// dateFilterLayout is the format of the dashboard's date-range filter
// inputs (HTML <input type="date"> values), and of the day-precision dates
// echoed back into them.
const dateFilterLayout = "2006-01-02"

// deviceFilters are the dashboard's device-list query filters, shared by
// the HTML dashboard and the JSON API's device list.
type deviceFilters struct {
	Search, Network, Zone, Console           string
	CreatedFrom, CreatedTo, SeenFrom, SeenTo string
}

func deviceFiltersFromQuery(q url.Values) deviceFilters {
	return deviceFilters{
		Search:      strings.TrimSpace(q.Get("q")),
		Network:     q.Get("network"),
		Zone:        q.Get("zone"),
		Console:     q.Get("console"),
		CreatedFrom: q.Get("created_from"),
		CreatedTo:   q.Get("created_to"),
		SeenFrom:    q.Get("seen_from"),
		SeenTo:      q.Get("seen_to"),
	}
}

func (h *Handlers) filteredDevices(f deviceFilters) ([]db.Device, error) {
	query := h.DB.Order("hostname")
	if f.Search != "" {
		like := "%" + f.Search + "%"
		query = query.Where("hostname LIKE ? OR mac LIKE ? OR ip_address LIKE ? OR uni_fi_name LIKE ? OR owner_username LIKE ? OR owner_name LIKE ? OR description LIKE ? OR os LIKE ?", like, like, like, like, like, like, like, like)
	}
	if f.Network == "none" {
		query = query.Where("network_id IS NULL")
	} else if id, err := strconv.ParseUint(f.Network, 10, 64); err == nil {
		query = query.Where("network_id = ?", uint(id))
	}
	if f.Zone != "" {
		query = query.Where("zone = ?", f.Zone)
	}
	if id, err := strconv.ParseUint(f.Console, 10, 64); err == nil {
		query = query.Where("controller_id = ?", uint(id))
	}
	if t, ok := parseFilterDate(f.CreatedFrom); ok {
		query = query.Where("created_at >= ?", t)
	}
	if t, ok := parseFilterDate(f.CreatedTo); ok {
		query = query.Where("created_at < ?", t.AddDate(0, 0, 1))
	}
	if t, ok := parseFilterDate(f.SeenFrom); ok {
		query = query.Where("last_seen >= ?", t)
	}
	if t, ok := parseFilterDate(f.SeenTo); ok {
		query = query.Where("last_seen < ?", t.AddDate(0, 0, 1))
	}
	var devices []db.Device
	err := query.Find(&devices).Error
	return devices, err
}

func (h *Handlers) dashboard(w http.ResponseWriter, r *http.Request) {
	f := deviceFiltersFromQuery(r.URL.Query())
	search, networkFilter, zoneFilter, consoleFilter := f.Search, f.Network, f.Zone, f.Console
	createdFrom, createdTo, seenFrom, seenTo := f.CreatedFrom, f.CreatedTo, f.SeenFrom, f.SeenTo

	devices, err := h.filteredDevices(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names, err := h.identityNames(devices)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var consoles []db.UnifiController
	if err := h.DB.Order("name").Find(&consoles).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	consoleNames := make(map[uint]string, len(consoles))
	for _, c := range consoles {
		consoleNames[c.ID] = c.Name
	}
	var networks []db.UnifiNetwork
	if err := h.DB.Order("name").Find(&networks).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	networksByID := make(map[uint]db.UnifiNetwork, len(networks))
	for _, n := range networks {
		networksByID[n.ID] = n
	}

	views := make([]deviceView, 0, len(devices))
	for _, d := range devices {
		var identityName string
		if d.IdentityID != nil {
			identityName = names[*d.IdentityID]
		}
		v := newDeviceView(d, identityName)
		v.ControllerName = consoleNames[d.ControllerID]
		if d.NetworkID != nil {
			v.Network = networksByID[*d.NetworkID]
		}
		views = append(views, v)
	}

	var zones []string
	if err := h.DB.Model(&db.Device{}).Where("zone <> ''").Distinct().Order("zone").Pluck("zone", &zones).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.render(w, r, "dashboard", pageData{
		Title:             "Devices",
		Devices:           views,
		Flash:             r.URL.Query().Get("flash"),
		Search:            search,
		FilterNetwork:     networkFilter,
		FilterConsole:     consoleFilter,
		Consoles:          consoles,
		FilterZone:        zoneFilter,
		FilterCreatedFrom: createdFrom,
		FilterCreatedTo:   createdTo,
		FilterSeenFrom:    seenFrom,
		FilterSeenTo:      seenTo,
		Networks:          networks,
		DeviceZones:       zones,
	})
}

// parseFilterDate parses a dashboard date-range filter value, ignoring
// blank/malformed input rather than erroring the whole page.
func parseFilterDate(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(dateFilterLayout, v)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// identityNames looks up the Identity name for every non-nil IdentityID
// among devices, keyed by identity ID for cheap lookup while rendering.
func (h *Handlers) identityNames(devices []db.Device) (map[uint]string, error) {
	ids := make([]uint, 0)
	seen := make(map[uint]bool)
	for _, d := range devices {
		if d.IdentityID != nil && !seen[*d.IdentityID] {
			seen[*d.IdentityID] = true
			ids = append(ids, *d.IdentityID)
		}
	}
	names := make(map[uint]string)
	if len(ids) == 0 {
		return names, nil
	}
	var identities []db.Identity
	if err := h.DB.Where("id IN ?", ids).Find(&identities).Error; err != nil {
		return nil, err
	}
	for _, i := range identities {
		names[i.ID] = i.Name
	}
	return names, nil
}

func (h *Handlers) deviceDetail(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	var events []db.SyncEvent
	if err := h.DB.Where("mac = ?", dev.MAC).Order("created_at desc").Limit(200).Find(&events).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var identityName string
	if dev.IdentityID != nil {
		var ident db.Identity
		if err := h.DB.First(&ident, *dev.IdentityID).Error; err == nil {
			identityName = ident.Name
		}
	}
	aliases, err := h.aliasViews(dev)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	view := newDeviceView(dev, identityName)
	if dev.ControllerID != 0 {
		var ctrl db.UnifiController
		if err := h.DB.First(&ctrl, dev.ControllerID).Error; err == nil {
			view.ControllerName = ctrl.Name
		}
	}
	if network, err := h.deviceNetwork(dev); err == nil {
		view.Network = network
	}
	records, recordsErr := h.deviceRecords(r.Context(), dev, aliases)
	var needsRepair bool
	for _, rec := range records {
		if rec.Role == "address" && (rec.Missing || !rec.Matches()) {
			needsRepair = true
			break
		}
	}
	data := pageData{
		Title:             dev.EffectiveHostname(),
		Device:            view,
		Aliases:           aliases,
		Events:            events,
		DNSRecords:        records,
		RecordNeedsRepair: needsRepair,
		Flash:             r.URL.Query().Get("flash"),
	}
	if recordsErr != nil {
		data.DNSRecordsError = recordsErr.Error()
	}
	h.render(w, r, "device", data)
}

func (h *Handlers) events(w http.ResponseWriter, r *http.Request) {
	macFilter := r.URL.Query().Get("mac")
	actorFilter := r.URL.Query().Get("actor")

	q := h.DB.Order("created_at desc").Limit(200)
	if macFilter != "" {
		q = q.Where("mac = ?", macFilter)
	}
	if actorFilter != "" {
		q = q.Where("actor = ?", actorFilter)
	}

	var events []db.SyncEvent
	if err := q.Find(&events).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var actors []string
	if err := h.DB.Model(&db.SyncEvent{}).Distinct().Order("actor").Pluck("actor", &actors).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.render(w, r, "events", pageData{
		Title:       "Sync Log",
		Events:      events,
		Actors:      actors,
		FilterMAC:   macFilter,
		FilterActor: actorFilter,
	})
}

func (h *Handlers) triggerSync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	flash := "Sync completed."
	success := true
	if err := h.Engine.RunOnce(ctx); err != nil {
		h.Logger.Error("manual sync failed", "error", err)
		flash = "Sync failed: " + err.Error()
		success = false
	}
	h.logAudit(r, "", db.SyncEventManualSync, flash, success)
	http.Redirect(w, r, "/?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

// repairPTRs rewrites any reverse DNS record that doesn't name the host
// netreg currently publishes at that address.
func (h *Handlers) repairPTRs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	report, err := h.Engine.RepairPTRs(ctx)
	if err != nil {
		h.Logger.Error("PTR repair failed", "error", err)
		flash := "Reverse DNS repair failed: " + err.Error()
		h.logAudit(r, "", db.SyncEventPTR, flash, false)
		http.Redirect(w, r, "/?flash="+url.QueryEscape(flash), http.StatusSeeOther)
		return
	}

	flash := fmt.Sprintf("Reverse DNS: checked %d, fixed %d.", report.Checked, len(report.Fixed))
	if len(report.Fixed) > 0 {
		flash += " " + summarize(report.Fixed, 5)
	}
	if len(report.Conflicts) > 0 {
		flash += fmt.Sprintf(" Skipped %d shared address(es): %s", len(report.Conflicts), summarize(report.Conflicts, 3))
	}
	if len(report.Errors) > 0 {
		flash += fmt.Sprintf(" %d failed: %s", len(report.Errors), summarize(report.Errors, 2))
	}
	h.logAudit(r, "", db.SyncEventPTR, flash, len(report.Errors) == 0)
	http.Redirect(w, r, "/?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

// repairRecords recreates any address (A) record netreg believes it has
// already published but that Technitium's live state doesn't actually
// hold -- the one gap the regular sync cycle can't see on its own, since it
// only compares against netreg's own last-known state, never the DNS
// server's.
func (h *Handlers) repairRecords(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	report, err := h.Engine.RepairRecords(ctx)
	if err != nil {
		h.Logger.Error("DNS record repair failed", "error", err)
		flash := "DNS record repair failed: " + err.Error()
		h.logAudit(r, "", db.SyncEventRepair, flash, false)
		http.Redirect(w, r, "/?flash="+url.QueryEscape(flash), http.StatusSeeOther)
		return
	}

	flash := fmt.Sprintf("DNS records: checked %d, fixed %d.", report.Checked, len(report.Fixed))
	if len(report.Fixed) > 0 {
		flash += " " + summarize(report.Fixed, 5)
	}
	if len(report.Errors) > 0 {
		flash += fmt.Sprintf(" %d failed: %s", len(report.Errors), summarize(report.Errors, 2))
	}
	h.logAudit(r, "", db.SyncEventRepair, flash, len(report.Errors) == 0)
	http.Redirect(w, r, "/?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

// repairDeviceRecord recreates a single device's address record if
// Technitium's live state doesn't match what netreg expects there.
func (h *Handlers) repairDeviceRecord(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	flash := "DNS record repaired."
	success := true
	if err := h.Engine.RepairDeviceRecord(ctx, dev.MAC); err != nil {
		success = errors.Is(err, netsync.ErrNothingToRepair)
		if success {
			flash = "DNS record already matched; nothing to repair."
		} else {
			flash = "DNS record repair failed: " + err.Error()
		}
	}
	h.logAudit(r, dev.MAC, db.SyncEventRepair, flash, success)
	http.Redirect(w, r, fmt.Sprintf("/devices/%d?flash=%s", dev.ID, url.QueryEscape(flash)), http.StatusSeeOther)
}

// summarize joins up to n items, noting how many more were left out.
func summarize(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, "; ") + "."
	}
	return fmt.Sprintf("%s; and %d more.", strings.Join(items[:n], "; "), len(items)-n)
}

func (h *Handlers) deviceByID(w http.ResponseWriter, r *http.Request) (db.Device, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid device id", http.StatusBadRequest)
		return db.Device{}, false
	}
	var dev db.Device
	if err := h.DB.First(&dev, uint(id)).Error; err != nil {
		http.Error(w, "device not found", http.StatusNotFound)
		return db.Device{}, false
	}
	return dev, true
}

func (h *Handlers) setOverride(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	hostname := r.FormValue("hostname")
	detail := "cleared hostname override"
	if hostname == "" {
		dev.OverrideHostname = nil
	} else {
		dev.OverrideHostname = &hostname
		detail = "set hostname override to " + hostname
	}
	// Force the next sync cycle to (re)apply this device's DNS record under
	// the new hostname.
	dev.DNSRecordSynced = false

	if err := h.DB.Save(&dev).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.logAudit(r, dev.MAC, db.SyncEventOverride, detail, true)
	h.Engine.Kick()
	redirectBack(w, r, "/", "")
}

func (h *Handlers) toggleExclude(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	if err := h.setExcluded(r, dev, !dev.Excluded); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	redirectBack(w, r, "/", "")
}

// setExcluded updates a device's Excluded flag and records the audit event.
func (h *Handlers) setExcluded(r *http.Request, dev db.Device, excluded bool) error {
	dev.Excluded = excluded
	if err := h.DB.Save(&dev).Error; err != nil {
		return err
	}
	action, detail := db.SyncEventExclude, "excluded from DNS sync"
	if !excluded {
		action, detail = db.SyncEventInclude, "re-included in DNS sync"
	}
	h.logAudit(r, dev.MAC, action, detail, true)
	return nil
}

func (h *Handlers) toggleManaged(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	if err := h.setManaged(r, dev, !dev.Managed); err != nil {
		var ie inputError
		if errors.As(err, &ie) {
			redirectBack(w, r, "/", ie.Error())
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	redirectBack(w, r, "/", "")
}

// setManaged updates a device's Managed flag and records the audit event.
// Managed is only meaningful for a Static-addressed device (see
// db.Device.Managed) -- setting it true on anything else is rejected.
func (h *Handlers) setManaged(r *http.Request, dev db.Device, managed bool) error {
	if managed && dev.AddressMode != db.AddressStatic {
		return inputError("Set this device to static addressing before marking it managed.")
	}
	dev.Managed = managed
	if err := h.DB.Save(&dev).Error; err != nil {
		return err
	}
	detail := "marked managed (DNS published even when UniFi doesn't see it)"
	if !managed {
		detail = "unmarked managed"
	}
	h.logAudit(r, dev.MAC, db.SyncEventManaged, detail, true)
	return nil
}

// bulkAction applies one action (include/exclude/forget) to every device ID
// posted from the dashboard's bulk-select checkboxes.
func (h *Handlers) bulkAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	action := r.FormValue("action")
	ids := r.Form["ids"]
	if len(ids) == 0 {
		http.Redirect(w, r, "/?flash="+url.QueryEscape("No devices selected."), http.StatusSeeOther)
		return
	}

	// Resolve the bulk owner once so a bad username fails the whole action
	// up front instead of once per device.
	bulkOwner := strings.TrimSpace(r.FormValue("owner"))
	if action == "assign" {
		if bulkOwner == "" {
			http.Redirect(w, r, "/?flash="+url.QueryEscape("Enter a username to assign."), http.StatusSeeOther)
			return
		}
		if _, err := h.lookupOwner(r.Context(), bulkOwner); err != nil {
			http.Redirect(w, r, "/?flash="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
	}

	count := 0
	for _, idStr := range ids {
		id, err := strconv.ParseUint(idStr, 10, 64)
		if err != nil {
			continue
		}
		var dev db.Device
		if err := h.DB.First(&dev, uint(id)).Error; err != nil {
			continue
		}
		switch action {
		case "include":
			if err := h.setExcluded(r, dev, false); err == nil {
				count++
			}
		case "exclude":
			if err := h.setExcluded(r, dev, true); err == nil {
				count++
			}
		case "forget":
			if err := h.forgetOne(r, dev); err == nil {
				count++
			}
		case "assign", "unassign":
			owner := ""
			if action == "assign" {
				owner = bulkOwner
			}
			if _, err := h.assignOwner(r, dev, owner); err == nil {
				count++
			}
		}
	}

	flash := fmt.Sprintf("Bulk %s applied to %d device(s).", action, count)
	redirectBack(w, r, "/", flash)
}

// forgetDevice removes a device from the registry entirely and, if it had a
// synced DNS record, deletes that record immediately rather than waiting on
// the sync engine's absence-based cleanup.
func (h *Handlers) forgetDevice(w http.ResponseWriter, r *http.Request) {
	dev, ok := h.deviceByID(w, r)
	if !ok {
		return
	}
	if err := h.forgetOne(r, dev); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The device's own page no longer exists, so only a listing is a
	// sensible place to go back to.
	if back := sameSiteReferer(r); back != "" && !strings.HasPrefix(back, deviceURL(dev)) {
		redirectBack(w, r, "/", "")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// redirectBack sends the browser back to the page the form was submitted
// from -- keeping the dashboard's filters and search -- with flash added,
// or to fallback when there's no usable same-site Referer.
func redirectBack(w http.ResponseWriter, r *http.Request, fallback, flash string) {
	target := sameSiteReferer(r)
	if target == "" {
		target = fallback
	}
	u, err := url.Parse(target)
	if err != nil {
		u = &url.URL{Path: fallback}
	}
	q := u.Query()
	q.Del("flash")
	if flash != "" {
		q.Set("flash", flash)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.RequestURI(), http.StatusSeeOther)
}

// sameSiteReferer returns the path+query of the request's Referer when it
// points at this same host, else "". Only a path is ever returned, so a
// forged Referer can't redirect off-site.
func sameSiteReferer(r *http.Request) string {
	ref, err := url.Parse(r.Referer())
	if err != nil || ref.Host != r.Host || !strings.HasPrefix(ref.Path, "/") || strings.HasPrefix(ref.Path, "//") {
		return ""
	}
	return ref.RequestURI()
}

// forgetOne removes dev and its aliases from the registry, taking down
// their live DNS records first on a best-effort basis: the DB rows are
// always removed regardless (so decommissioning a device never gets stuck
// on an unreachable DNS server), but a failed live delete is returned as
// an error -- not just logged -- so a caller that needs to know (e.g. to
// verify with a follow-up read) can tell forgetting didn't fully succeed.
func (h *Handlers) forgetOne(r *http.Request, dev db.Device) error {
	var dnsErrs []error

	if dev.DNSRecordSynced && !dev.Excluded && dev.Zone != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		dns, err := h.DNS(ctx)
		if err != nil {
			h.Logger.Error("failed to build technitium client to forget device", "mac", dev.MAC, "error", err)
			dnsErrs = append(dnsErrs, fmt.Errorf("connecting to DNS server: %w", err))
		} else {
			domain := dev.EffectiveHostname() + "." + dev.Zone
			if err := dns.DeleteRecord(ctx, technitium.DeleteRecordRequest{
				Domain:    domain,
				Zone:      dev.Zone,
				Type:      "A",
				IPAddress: dev.IPAddress,
			}); err != nil {
				h.Logger.Error("failed to delete DNS record for forgotten device", "mac", dev.MAC, "domain", domain, "error", err)
				dnsErrs = append(dnsErrs, fmt.Errorf("deleting A record %s: %w", domain, err))
			}
		}
	}

	// Take the device's CNAME aliases down with it.
	var aliases []db.DeviceAlias
	if err := h.DB.Where("device_id = ?", dev.ID).Find(&aliases).Error; err != nil {
		return err
	}
	for _, a := range aliases {
		if a.Synced {
			if err := h.deleteAliasRecord(r.Context(), a); err != nil {
				h.Logger.Error("failed to delete CNAME for forgotten device", "mac", dev.MAC, "name", a.SyncedName, "error", err)
				dnsErrs = append(dnsErrs, fmt.Errorf("deleting CNAME %s: %w", a.SyncedName, err))
			}
		}
	}
	if err := h.DB.Where("device_id = ?", dev.ID).Delete(&db.DeviceAlias{}).Error; err != nil {
		return err
	}

	if err := h.DB.Delete(&dev).Error; err != nil {
		return err
	}
	h.logAudit(r, dev.MAC, db.SyncEventForget, "forgot device "+dev.EffectiveHostname(), len(dnsErrs) == 0)
	return errors.Join(dnsErrs...)
}
