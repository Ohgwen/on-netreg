package sync

import (
	"context"
	"errors"
	"testing"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/technitium"
)

func seedSyncedDevice(t *testing.T, gdb *gorm.DB, mac, hostname, zone, ip string) {
	t.Helper()
	dev := db.Device{
		MAC:             mac,
		Hostname:        hostname,
		Zone:            zone,
		IPAddress:       ip,
		DNSRecordSynced: true,
	}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatalf("seeding device: %v", err)
	}
}

func TestRepairRecordsRecreatesMissingRecord(t *testing.T) {
	gdb := testDB(t)
	seedTechnitium(t, gdb)
	seedSyncedDevice(t, gdb, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50")

	// No records at all in the fake server: the A record is missing.
	dns := &fakeDNS{}
	e := newTestEngine(gdb, dns, fakeUnifi{})

	report, err := e.RepairRecords(context.Background())
	if err != nil {
		t.Fatalf("RepairRecords: %v", err)
	}
	if report.Checked != 1 {
		t.Errorf("expected 1 checked, got %d", report.Checked)
	}
	if len(report.Fixed) != 1 {
		t.Fatalf("expected 1 fixed, got %d: %v", len(report.Fixed), report.Fixed)
	}
	if len(dns.addCalls) != 1 || dns.addCalls[0].IPAddress != "192.168.1.50" {
		t.Errorf("expected a recreating AddRecord call, got %+v", dns.addCalls)
	}

	var events []db.SyncEvent
	if err := gdb.Where("action = ?", db.SyncEventRepair).Find(&events).Error; err != nil {
		t.Fatalf("querying events: %v", err)
	}
	if len(events) != 1 || !events[0].Success {
		t.Errorf("expected 1 successful repair event, got %+v", events)
	}
}

func TestRepairRecordsLeavesMatchingRecordAlone(t *testing.T) {
	gdb := testDB(t)
	seedTechnitium(t, gdb)
	seedSyncedDevice(t, gdb, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50")

	dns := &fakeDNS{records: map[string][]technitium.DNSRecord{
		"laptop.lan.example.com\x00lan.example.com": {
			{Name: "laptop.lan.example.com", Type: "A", RData: map[string]any{"ipAddress": "192.168.1.50"}},
		},
	}}
	e := newTestEngine(gdb, dns, fakeUnifi{})

	report, err := e.RepairRecords(context.Background())
	if err != nil {
		t.Fatalf("RepairRecords: %v", err)
	}
	if len(report.Fixed) != 0 {
		t.Errorf("expected nothing fixed, got %v", report.Fixed)
	}
	if len(dns.addCalls) != 0 {
		t.Errorf("expected no AddRecord calls, got %d", len(dns.addCalls))
	}
}

func TestRepairDeviceRecordFixesOneDevice(t *testing.T) {
	gdb := testDB(t)
	seedTechnitium(t, gdb)
	seedSyncedDevice(t, gdb, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50")

	dns := &fakeDNS{}
	e := newTestEngine(gdb, dns, fakeUnifi{})

	if err := e.RepairDeviceRecord(context.Background(), "10:bb:cc:dd:ee:01"); err != nil {
		t.Fatalf("RepairDeviceRecord: %v", err)
	}
	if len(dns.addCalls) != 1 {
		t.Fatalf("expected 1 AddRecord call, got %d", len(dns.addCalls))
	}
}

func TestRepairDeviceRecordReportsNothingToRepair(t *testing.T) {
	gdb := testDB(t)
	seedTechnitium(t, gdb)
	seedSyncedDevice(t, gdb, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50")

	dns := &fakeDNS{records: map[string][]technitium.DNSRecord{
		"laptop.lan.example.com\x00lan.example.com": {
			{Name: "laptop.lan.example.com", Type: "A", RData: map[string]any{"ipAddress": "192.168.1.50"}},
		},
	}}
	e := newTestEngine(gdb, dns, fakeUnifi{})

	err := e.RepairDeviceRecord(context.Background(), "10:bb:cc:dd:ee:01")
	if !errors.Is(err, ErrNothingToRepair) {
		t.Fatalf("expected ErrNothingToRepair, got %v", err)
	}
}
