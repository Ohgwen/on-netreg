package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/technitium"
)

// failingDNS implements DNSClient, failing every DeleteRecord so forgetOne
// can be tested without a live Technitium server.
type failingDNS struct{}

func (failingDNS) DeleteRecord(ctx context.Context, r technitium.DeleteRecordRequest) error {
	return errors.New("technitium unreachable")
}
func (failingDNS) ListZones(ctx context.Context) ([]technitium.ZoneInfo, error) { return nil, nil }
func (failingDNS) GetRecords(ctx context.Context, domain, zone string, listZone bool) ([]technitium.DNSRecord, error) {
	return nil, nil
}

func TestForgetOneReturnsErrorWhenDNSDeleteFails(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "admin" }
	h.DNS = func(context.Context) (DNSClient, error) { return failingDNS{}, nil }

	dev := db.Device{
		MAC: "aa:bb:cc:dd:ee:07", Hostname: "printer", Zone: "example.com",
		IPAddress: "10.0.0.5", DNSRecordSynced: true,
	}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("POST", "/devices/1/forget", nil)
	err := h.forgetOne(r, dev)
	if err == nil {
		t.Fatal("expected an error when the live DNS delete fails")
	}

	// The device row is still removed -- decommissioning doesn't get stuck
	// on an unreachable DNS server.
	if err := gdb.First(&db.Device{}, dev.ID).Error; err == nil {
		t.Fatal("device row should have been deleted despite the DNS failure")
	}

	var events []db.SyncEvent
	gdb.Where("mac = ?", dev.MAC).Find(&events)
	if len(events) != 1 || events[0].Success {
		t.Errorf("expected one failed forget audit event, got %+v", events)
	}
}

func TestForgetOneSucceedsWhenDNSDeleteSucceeds(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "admin" }
	h.DNS = func(context.Context) (DNSClient, error) { return fakeZones{}, nil }

	dev := db.Device{MAC: "aa:bb:cc:dd:ee:08", Hostname: "printer"}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("POST", "/devices/1/forget", nil)
	if err := h.forgetOne(r, dev); err != nil {
		t.Fatalf("forgetOne() = %v, want nil", err)
	}
}
