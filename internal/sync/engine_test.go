package sync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/settings"
	"github.com/Ohgwen/on-netreg/internal/technitium"
	"github.com/Ohgwen/on-netreg/internal/unifi"
)

type fakeUnifi struct {
	clients []unifi.NetworkClient
	err     error
}

func (f fakeUnifi) FetchClients(ctx context.Context) ([]unifi.NetworkClient, error) {
	return f.clients, f.err
}

type fakeDNS struct {
	addCalls    []technitium.AddRecordRequest
	updateCalls []technitium.UpdateRecordRequest
	deleteCalls []technitium.DeleteRecordRequest
	ptrCalls    map[string]string // ip -> name

	addErr, updateErr, deleteErr, getRecordsErr error

	// records, keyed by "domain\x00zone", is what GetRecords returns.
	records map[string][]technitium.DNSRecord
}

func (f *fakeDNS) GetRecords(ctx context.Context, domain, zone string, listZone bool) ([]technitium.DNSRecord, error) {
	if f.getRecordsErr != nil {
		return nil, f.getRecordsErr
	}
	return f.records[domain+"\x00"+zone], nil
}

func (f *fakeDNS) AddRecord(ctx context.Context, r technitium.AddRecordRequest) error {
	f.addCalls = append(f.addCalls, r)
	return f.addErr
}

func (f *fakeDNS) UpdateRecord(ctx context.Context, r technitium.UpdateRecordRequest) error {
	f.updateCalls = append(f.updateCalls, r)
	return f.updateErr
}

func (f *fakeDNS) SetPTR(ctx context.Context, ip, name string, ttl int) error {
	if f.ptrCalls == nil {
		f.ptrCalls = map[string]string{}
	}
	f.ptrCalls[ip] = name
	return nil
}

func (f *fakeDNS) DeleteRecord(ctx context.Context, r technitium.DeleteRecordRequest) error {
	f.deleteCalls = append(f.deleteCalls, r)
	return f.deleteErr
}

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	// Each test gets its own named in-memory database so state from one
	// test doesn't leak into the next via a shared cache.
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	gdb, err := db.Open(config.DatabaseConfig{Driver: "sqlite", DSN: dsn})
	if err != nil {
		t.Fatalf("opening test db: %v", err)
	}
	return gdb
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func seedAppSettings(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	if err := gdb.Create(&db.AppSettings{ID: 1, FallbackPattern: "{vendor}-{macsuffix}"}).Error; err != nil {
		t.Fatalf("seeding app settings: %v", err)
	}
}

func seedTechnitium(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	if err := gdb.Create(&db.TechnitiumSettings{ID: 1}).Error; err != nil {
		t.Fatalf("seeding technitium settings: %v", err)
	}
}

func seedController(t *testing.T, gdb *gorm.DB, defaultZone string) db.UnifiController {
	t.Helper()
	ctrl := db.UnifiController{
		Name:        "default",
		BaseURL:     "https://udm.local",
		Site:        "default",
		DefaultZone: defaultZone,
		Enabled:     true,
	}
	if err := gdb.Create(&ctrl).Error; err != nil {
		t.Fatalf("seeding controller: %v", err)
	}
	return ctrl
}

func newTestEngine(gdb *gorm.DB, dns DNSClient, uc UnifiClient) *Engine {
	return &Engine{
		DB:        gdb,
		Logger:    silentLogger(),
		SecretKey: settings.Key("test-secret"),
		NewUnifiClient: func(config.UnifiConfig) (UnifiClient, error) {
			return uc, nil
		},
		NewDNSClient: func(config.TechnitiumConfig) DNSClient {
			return dns
		},
	}
}

func TestRunOnceCreatesDeviceAndDNSRecord(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	seedController(t, gdb, "lan.example.com")

	dns := &fakeDNS{}
	uc := fakeUnifi{clients: []unifi.NetworkClient{{MAC: "10:bb:cc:dd:ee:01", Name: "Laptop", IP: "192.168.1.100"}}}
	e := newTestEngine(gdb, dns, uc)

	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	var devices []db.Device
	if err := gdb.Find(&devices).Error; err != nil {
		t.Fatalf("querying devices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}
	if devices[0].Hostname != "laptop" || !devices[0].DNSRecordSynced {
		t.Errorf("unexpected device state: %+v", devices[0])
	}
	if devices[0].Zone != "lan.example.com" {
		t.Errorf("zone = %q, want lan.example.com", devices[0].Zone)
	}

	if len(dns.addCalls) != 1 {
		t.Fatalf("expected 1 AddRecord call, got %d", len(dns.addCalls))
	}
	if dns.addCalls[0].Domain != "laptop.lan.example.com" {
		t.Errorf("domain = %q, want laptop.lan.example.com", dns.addCalls[0].Domain)
	}
}

func TestRunOnceMarksDeviceUnsyncedOnDNSFailure(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	seedController(t, gdb, "lan.example.com")

	dns := &fakeDNS{addErr: errors.New("technitium unreachable")}
	uc := fakeUnifi{clients: []unifi.NetworkClient{{MAC: "10:bb:cc:dd:ee:01", Name: "Laptop", IP: "192.168.1.100"}}}
	e := newTestEngine(gdb, dns, uc)

	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	var devices []db.Device
	if err := gdb.Find(&devices).Error; err != nil {
		t.Fatalf("querying devices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}
	if devices[0].DNSRecordSynced {
		t.Errorf("expected DNSRecordSynced=false after DNS error")
	}
	if devices[0].LastSyncError == "" {
		t.Errorf("expected LastSyncError to be set")
	}

	var events []db.SyncEvent
	if err := gdb.Find(&events).Error; err != nil {
		t.Fatalf("querying sync events: %v", err)
	}
	if len(events) != 1 || events[0].Success {
		t.Fatalf("expected 1 failed sync event, got %+v", events)
	}
	if events[0].Actor != db.SystemActor {
		t.Errorf("actor = %q, want %q", events[0].Actor, db.SystemActor)
	}
}

func TestRunOnceSkipsExcludedDevice(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	ctrl := seedController(t, gdb, "lan.example.com")

	if err := gdb.Create(&db.Device{MAC: "10:bb:cc:dd:ee:01", ControllerID: ctrl.ID, Hostname: "laptop", Zone: "lan.example.com", Excluded: true}).Error; err != nil {
		t.Fatalf("seeding device: %v", err)
	}

	dns := &fakeDNS{}
	uc := fakeUnifi{clients: []unifi.NetworkClient{{MAC: "10:bb:cc:dd:ee:01", Name: "Laptop", IP: "192.168.1.100"}}}
	e := newTestEngine(gdb, dns, uc)

	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	if len(dns.addCalls) != 0 || len(dns.updateCalls) != 0 {
		t.Errorf("expected no DNS calls for excluded device, got add=%d update=%d", len(dns.addCalls), len(dns.updateCalls))
	}
}

func TestRunOnceTakesDownAndRecreatesRecordAsIPComesAndGoes(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	seedController(t, gdb, "lan.example.com")

	dns := &fakeDNS{}
	uc := &mutableUnifi{clients: []unifi.NetworkClient{{MAC: "10:bb:cc:dd:ee:01", Name: "Laptop", IP: "192.168.1.100"}}}
	e := newTestEngine(gdb, dns, uc)

	// Cycle 1: device has an IP, gets created and marked synced.
	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce (create): %v", err)
	}
	var dev db.Device
	if err := gdb.First(&dev).Error; err != nil {
		t.Fatalf("querying device: %v", err)
	}
	if !dev.DNSRecordSynced || len(dns.addCalls) != 1 {
		t.Fatalf("expected device synced after create, got synced=%v addCalls=%d", dev.DNSRecordSynced, len(dns.addCalls))
	}

	// Cycle 2: the client loses its IP -- the record should come down and
	// DNSRecordSynced should flip to false (not stay true, which would
	// silently leave the stale record in Technitium forever).
	uc.clients[0].IP = ""
	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce (delete): %v", err)
	}
	if err := gdb.First(&dev).Error; err != nil {
		t.Fatalf("querying device: %v", err)
	}
	if dev.DNSRecordSynced {
		t.Errorf("expected DNSRecordSynced=false after the record was taken down")
	}
	if len(dns.deleteCalls) != 1 {
		t.Fatalf("expected 1 DeleteRecord call, got %d", len(dns.deleteCalls))
	}

	// Cycle 3: the IP comes back -- the record should be (re)created, not
	// "updated" against a record that no longer exists.
	uc.clients[0].IP = "192.168.1.100"
	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce (recreate): %v", err)
	}
	if err := gdb.First(&dev).Error; err != nil {
		t.Fatalf("querying device: %v", err)
	}
	if !dev.DNSRecordSynced {
		t.Errorf("expected DNSRecordSynced=true after the record was recreated")
	}
	if len(dns.addCalls) != 2 {
		t.Fatalf("expected a 2nd AddRecord call to recreate the record, got %d total", len(dns.addCalls))
	}
	if len(dns.updateCalls) != 0 {
		t.Errorf("expected no UpdateRecord calls (nothing to update -- the record was gone), got %d", len(dns.updateCalls))
	}
}

type mutableUnifi struct {
	clients []unifi.NetworkClient
}

func (m *mutableUnifi) FetchClients(ctx context.Context) ([]unifi.NetworkClient, error) {
	return m.clients, nil
}

func TestRunOnceNoOpWithNoControllers(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)

	dns := &fakeDNS{}
	uc := fakeUnifi{}
	e := newTestEngine(gdb, dns, uc)

	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(dns.addCalls) != 0 {
		t.Errorf("expected no DNS calls with no controllers configured")
	}
}

// A device that lives on one controller but is still in another
// controller's historical client list (offline, no IP) must not have its
// record deleted by that other controller's pass every cycle.
func TestRunOnceIgnoresOtherControllersHistoricalClient(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	home := seedController(t, gdb, "lan.example.com")
	knox := db.UnifiController{Name: "knox", BaseURL: "https://knox.local", Site: "default", DefaultZone: "lan.example.com", Enabled: true}
	if err := gdb.Create(&knox).Error; err != nil {
		t.Fatal(err)
	}

	const mac = "10:bb:cc:dd:ee:09"
	dev := db.Device{MAC: mac, Hostname: "tablet", Zone: "lan.example.com", ControllerID: knox.ID,
		IPAddress: "10.3.0.5", DNSRecordSynced: true, FirstSeen: time.Now(), LastSeen: time.Now()}
	if err := gdb.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}

	clients := map[string]fakeUnifi{
		home.BaseURL: {clients: []unifi.NetworkClient{{MAC: mac, Name: "tablet"}}},                               // historical, no IP
		knox.BaseURL: {clients: []unifi.NetworkClient{{MAC: mac, Name: "tablet", IP: "10.3.0.5", Online: true}}}, // connected here
	}
	dns := &fakeDNS{}
	e := newTestEngine(gdb, dns, nil)
	e.NewUnifiClient = func(c config.UnifiConfig) (UnifiClient, error) { return clients[c.BaseURL], nil }

	for i := 0; i < 2; i++ {
		if err := e.RunOnce(context.Background()); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
	}
	if len(dns.deleteCalls) != 0 || len(dns.addCalls) != 0 || len(dns.updateCalls) != 0 {
		t.Fatalf("expected no DNS churn, got deletes=%d adds=%d updates=%d", len(dns.deleteCalls), len(dns.addCalls), len(dns.updateCalls))
	}
	var got db.Device
	gdb.Where("mac = ?", mac).First(&got)
	if got.ControllerID != knox.ID || !got.DNSRecordSynced {
		t.Errorf("device = controller %d synced %v, want knox and synced", got.ControllerID, got.DNSRecordSynced)
	}
}

// Kick must never block, and requests made while a cycle is queued
// coalesce into one.
func TestKickCoalesces(t *testing.T) {
	e := &Engine{}
	for i := 0; i < 5; i++ {
		e.Kick()
	}
	if n := len(e.kickChan()); n != 1 {
		t.Fatalf("queued kicks = %d, want 1", n)
	}
}

// fakeImporter is a UniFi client that also lists its controller's networks.
type fakeImporter struct {
	fakeUnifi
	networks []unifi.Network
}

func (f fakeImporter) FetchNetworks(ctx context.Context) ([]unifi.Network, error) {
	return f.networks, nil
}

// Networks are imported from the controller each cycle, and a device is
// placed on the network its address is in -- not the one UniFi names.
func TestRunOncePlacesDeviceBySubnetNotUnifiNetwork(t *testing.T) {
	gdb := testDB(t)
	seedAppSettings(t, gdb)
	seedTechnitium(t, gdb)
	seedController(t, gdb, "lan.example.com")

	uc := fakeImporter{
		fakeUnifi: fakeUnifi{clients: []unifi.NetworkClient{{
			MAC: "10:bb:cc:dd:ee:01", Name: "Camera", IP: "10.0.20.15", Online: true,
			// UniFi claims the camera is on the main LAN; its address says IoT.
			NetworkID: "lan-id", Network: "LAN",
		}}},
		networks: []unifi.Network{
			{ID: "lan-id", Name: "LAN", IPSubnet: "10.0.0.1/24"},
			{ID: "iot-id", Name: "IoT", IPSubnet: "10.0.20.1/24"},
		},
	}
	dns := &fakeDNS{}
	e := newTestEngine(gdb, dns, uc)

	// Map IoT to its own zone once the import has created it.
	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	var iot db.UnifiNetwork
	if err := gdb.Where("unifi_network_id = ?", "iot-id").First(&iot).Error; err != nil {
		t.Fatalf("IoT network not imported: %v", err)
	}
	iot.Zone = "iot.example.com"
	gdb.Save(&iot)
	if err := e.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	var dev db.Device
	gdb.Where("mac = ?", "10:bb:cc:dd:ee:01").First(&dev)
	if dev.NetworkID == nil || *dev.NetworkID != iot.ID {
		t.Fatalf("device network = %v, want IoT (%d)", dev.NetworkID, iot.ID)
	}
	if dev.Zone != "iot.example.com" {
		t.Errorf("zone = %q, want iot.example.com", dev.Zone)
	}
	if dev.UniFiNetworkName != "LAN" {
		t.Errorf("UniFi's own label should still be kept for display, got %q", dev.UniFiNetworkName)
	}
}
