package handlers

import (
	"context"
	"fmt"
	"github.com/Ohgwen/on-netreg/internal/api/web"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/directory"
	"github.com/Ohgwen/on-netreg/internal/registry"
	netsync "github.com/Ohgwen/on-netreg/internal/sync"
	"github.com/Ohgwen/on-netreg/internal/technitium"
	"github.com/Ohgwen/on-netreg/internal/unifi"
)

// fakeEngine counts sync requests instead of running them.
type fakeEngine struct{ runs, kicks int }

func (f *fakeEngine) RunOnce(ctx context.Context) error { f.runs++; return nil }
func (f *fakeEngine) Kick()                             { f.kicks++ }
func (f *fakeEngine) RepairPTRs(ctx context.Context) (netsync.PTRReport, error) {
	return netsync.PTRReport{}, nil
}
func (f *fakeEngine) RepairRecords(ctx context.Context) (netsync.RecordsReport, error) {
	return netsync.RecordsReport{}, nil
}
func (f *fakeEngine) RepairDeviceRecord(ctx context.Context, mac string) error { return nil }

type fakeDirectory struct{ users map[string]directory.User }

func (f fakeDirectory) Search(ctx context.Context, q string) ([]directory.User, error) {
	return nil, nil
}

func (f fakeDirectory) Lookup(ctx context.Context, username string) (directory.User, error) {
	if u, ok := f.users[username]; ok {
		return u, nil
	}
	return directory.User{}, directory.ErrNotFound
}

func testHandlers(t *testing.T) (*Handlers, *gorm.DB) {
	t.Helper()
	gdb, err := db.Open(config.DatabaseConfig{Driver: "sqlite", DSN: fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())})
	if err != nil {
		t.Fatal(err)
	}
	return &Handlers{
		DB:     gdb,
		Engine: &fakeEngine{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Directory: fakeDirectory{users: map[string]directory.User{
			"alice": {Username: "alice", Name: "Alice A", Email: "alice@example.com"},
		}},
	}, gdb
}

func TestRegisterNewDevice(t *testing.T) {
	h, gdb := testHandlers(t)
	dev, existed, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: "AA-BB-CC-DD-EE-01", Hostname: "Front Printer", Owner: "alice"})
	if err != nil || existed {
		t.Fatalf("registerDevice = %v, existed=%v", err, existed)
	}
	var got db.Device
	if err := gdb.First(&got, dev.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.MAC != "aa:bb:cc:dd:ee:01" || got.EffectiveHostname() != "front-printer" {
		t.Errorf("stored %q / %q", got.MAC, got.EffectiveHostname())
	}
	if got.ControllerID != 0 || !got.Registered || got.OwnerUsername != "alice" || got.OwnerName != "Alice A" {
		t.Errorf("unexpected device: %+v", got)
	}
}

func TestRegisterExistingDeviceChangesHostnameKeepsRecord(t *testing.T) {
	h, gdb := testHandlers(t)
	seen := db.Device{MAC: "aa:bb:cc:dd:ee:02", Hostname: "old", ControllerID: 3, DNSRecordSynced: true, Excluded: true, IPAddress: "10.0.0.5"}
	if err := gdb.Create(&seen).Error; err != nil {
		t.Fatal(err)
	}
	dev, existed, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: "aa:bb:cc:dd:ee:02", Hostname: "new-name", Owner: ""})
	if err != nil || !existed {
		t.Fatalf("registerDevice = %v, existed=%v", err, existed)
	}
	if dev.EffectiveHostname() != "new-name" || dev.Excluded || dev.ControllerID != 3 {
		t.Errorf("unexpected device: %+v", dev)
	}
	// Must stay synced so the next reconcile issues an in-place update
	// rather than a create that would orphan the old record.
	if !dev.DNSRecordSynced {
		t.Error("DNSRecordSynced was cleared")
	}
	var n int64
	gdb.Model(&db.Device{}).Count(&n)
	if n != 1 {
		t.Errorf("%d devices, want 1", n)
	}
}

func TestRegisterValidation(t *testing.T) {
	h, gdb := testHandlers(t)
	member := db.Device{MAC: "aa:bb:cc:dd:ee:03", Hostname: "m", IdentityID: new(uint)}
	*member.IdentityID = 1
	gdb.Create(&member)

	cases := []struct{ name, mac, host, owner string }{
		{"bad mac", "nope", "x", ""},
		{"empty hostname", "aa:bb:cc:dd:ee:04", "  !!  ", ""},
		{"unknown owner", "aa:bb:cc:dd:ee:04", "x", "mallory"},
		{"identity member", "aa:bb:cc:dd:ee:03", "x", ""},
	}
	for _, c := range cases {
		_, _, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: c.mac, Hostname: c.host, Owner: c.owner})
		if _, ok := err.(inputError); !ok {
			t.Errorf("%s: err = %v, want inputError", c.name, err)
		}
	}
	var n int64
	gdb.Model(&db.Device{}).Where("mac = ?", "aa:bb:cc:dd:ee:04").Count(&n)
	if n != 0 {
		t.Error("invalid registration still created a device")
	}
}

func TestRegisterWithoutLDAPRejectsOwner(t *testing.T) {
	h, _ := testHandlers(t)
	h.Directory = nil
	if _, _, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: "aa:bb:cc:dd:ee:05", Hostname: "x", Owner: "alice"}); err == nil {
		t.Error("expected error assigning owner with LDAP disabled")
	}
}

func TestCreateAliasValidation(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "admin" }
	a := db.Device{MAC: "aa:bb:cc:dd:ee:10", Hostname: "web1", Zone: "lan"}
	b := db.Device{MAC: "aa:bb:cc:dd:ee:11", Hostname: "web2", Zone: "lan"}
	gdb.Create(&a)
	gdb.Create(&b)
	r := httptest.NewRequest("POST", "/", nil)

	if _, err := h.createAlias(r, a, "WWW"); err != nil {
		t.Fatalf("valid alias rejected: %v", err)
	}
	for name, c := range map[string]struct {
		dev   db.Device
		label string
	}{
		"blank":              {a, " !! "},
		"own hostname":       {a, "web1"},
		"other's hostname":   {a, "web2"},
		"duplicate":          {a, "www"},
		"other device alias": {b, "www"},
	} {
		if _, err := h.createAlias(r, c.dev, c.label); err == nil {
			t.Errorf("%s: expected rejection", name)
		} else if _, ok := err.(inputError); !ok {
			t.Errorf("%s: err = %v, want inputError", name, err)
		}
	}
}

func TestDashboardShowsAndFiltersByConsole(t *testing.T) {
	h, gdb := testHandlers(t)
	pages, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	h.Pages = pages
	h.CurrentUser = func(*http.Request) string { return "admin" }
	h.IsAdmin = func(*http.Request) bool { return true }
	c1 := db.UnifiController{Name: "HQ-UDM", BaseURL: "x"}
	c2 := db.UnifiController{Name: "Branch-UDM", BaseURL: "x"}
	gdb.Create(&c1)
	gdb.Create(&c2)
	gdb.Create(&db.Device{MAC: "aa:bb:cc:dd:ee:20", Hostname: "on-hq", ControllerID: c1.ID})
	gdb.Create(&db.Device{MAC: "aa:bb:cc:dd:ee:21", Hostname: "on-branch", ControllerID: c2.ID})

	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, httptest.NewRequest("GET", fmt.Sprintf("/?console=%d", c2.ID), nil))
	body := rec.Body.String()
	if !strings.Contains(body, "on-branch") || strings.Contains(body, "on-hq") {
		t.Errorf("console filter did not narrow the list:\n%s", body)
	}
	if !strings.Contains(body, "Branch-UDM") {
		t.Error("console name not shown")
	}
}

type fakeZones struct{ zones []string }

func (f fakeZones) DeleteRecord(context.Context, technitium.DeleteRecordRequest) error { return nil }
func (f fakeZones) GetRecords(context.Context, string, string, bool) ([]technitium.DNSRecord, error) {
	return nil, nil
}
func (f fakeZones) ListZones(context.Context) ([]technitium.ZoneInfo, error) {
	out := make([]technitium.ZoneInfo, len(f.zones))
	for i, z := range f.zones {
		out[i] = technitium.ZoneInfo{Name: z}
	}
	return out, nil
}

func TestRegisterZoneOSDescription(t *testing.T) {
	h, gdb := testHandlers(t)
	h.DNS = func(context.Context) (DNSClient, error) { return fakeZones{zones: []string{"iot.example.com"}}, nil }

	dev, _, err := h.registerDevice(context.Background(), "admin", registerInput{
		MAC: "aa:bb:cc:dd:ee:30", Hostname: "cam", Zone: " IOT.example.com. ", OS: " Linux ", Description: "Garage camera",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got db.Device
	gdb.First(&got, dev.ID)
	if got.ZoneOverride != "iot.example.com" || got.OS != "Linux" || got.Description != "Garage camera" {
		t.Errorf("stored %+v", got)
	}

	for _, zone := range []string{"missing.example.com", "bad zone!"} {
		_, _, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: "aa:bb:cc:dd:ee:31", Hostname: "x", Zone: zone})
		if _, ok := err.(inputError); !ok {
			t.Errorf("zone %q: err = %v, want inputError", zone, err)
		}
	}

	// Blank zone clears the pin.
	dev, _, err = h.registerDevice(context.Background(), "admin", registerInput{MAC: "aa:bb:cc:dd:ee:30", Hostname: "cam"})
	if err != nil || dev.ZoneOverride != "" {
		t.Errorf("blank zone should clear pin: %v %+v", err, dev)
	}
}

func TestCreateAliasFQDN(t *testing.T) {
	h, gdb := testHandlers(t)
	h.CurrentUser = func(*http.Request) string { return "admin" }
	h.DNS = func(context.Context) (DNSClient, error) {
		return fakeZones{zones: []string{"lan.example.com", "example.com", "other.example.org"}}, nil
	}
	dev := db.Device{MAC: "aa:bb:cc:dd:ee:40", Hostname: "web1", Zone: "lan.example.com"}
	gdb.Create(&dev)
	r := httptest.NewRequest("POST", "/", nil)

	cases := []struct {
		in, label, zone string
		ok              bool
	}{
		{"www", "www", "", true},
		{"Blog.LAN.example.com.", "blog", "", true},       // device's own zone -> follows device
		{"shop.example.com", "shop", "example.com", true}, // longest known suffix, pinned
		{"a.b.other.example.org", "a.b", "other.example.org", true},
		{"x.unknown.net", "", "", false},
		{"lan.example.com", "", "", false}, // zone apex, no name
		{"bad_name.example.com", "", "", false},
	}
	for _, c := range cases {
		label, zone, err := h.parseAlias(r.Context(), dev, c.in)
		if (err == nil) != c.ok || label != c.label || zone != c.zone {
			t.Errorf("parseAlias(%q) = %q, %q, %v; want %q, %q, ok=%v", c.in, label, zone, err, c.label, c.zone, c.ok)
		}
	}

	if _, err := h.createAlias(r, dev, "shop.example.com"); err != nil {
		t.Fatal(err)
	}
	var a db.DeviceAlias
	gdb.Where("label = ?", "shop").First(&a)
	if a.Zone != "example.com" {
		t.Errorf("zone = %q", a.Zone)
	}
	// Same name in the device's own zone is a different FQDN, so allowed.
	if _, err := h.createAlias(r, dev, "shop"); err != nil {
		t.Errorf("same label in another zone rejected: %v", err)
	}
	if _, err := h.createAlias(r, dev, "shop.example.com"); err == nil {
		t.Error("duplicate FQDN accepted")
	}
}

// Re-registering a device that already has a DNS record must leave the
// reconcile able to see the rename, so the record is renamed rather than
// left under the old name with the device marked synced.
func TestRegisterRenameIsAppliedByReconcile(t *testing.T) {
	h, gdb := testHandlers(t)
	seen := db.Device{MAC: "aa:bb:cc:dd:ee:20", Hostname: "pgsql-01", Zone: "infra.example.com", ControllerID: 1,
		DNSRecordSynced: true, IPAddress: "10.0.0.11", FirstSeen: time.Now(), LastSeen: time.Now()}
	if err := gdb.Create(&seen).Error; err != nil {
		t.Fatal(err)
	}
	dev, _, err := h.registerDevice(context.Background(), "admin", registerInput{MAC: seen.MAC, Hostname: "on-db-01", Zone: "infra.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	client := unifi.NetworkClient{MAC: seen.MAC, IP: "10.0.0.11", Online: true}
	res := registry.Reconcile(time.Now(), 1, []db.Device{dev}, []unifi.NetworkClient{client},
		config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}"},
		func(unifi.NetworkClient) registry.NetworkInfo { return registry.NetworkInfo{Zone: "infra.example.com"} }, nil)

	if len(res.Changes) != 1 || res.Changes[0].Kind != registry.ChangeUpdate ||
		res.Changes[0].PreviousHostname != "pgsql-01" || res.Changes[0].Hostname != "on-db-01" {
		t.Fatalf("changes = %+v, want one update pgsql-01 -> on-db-01", res.Changes)
	}
}
