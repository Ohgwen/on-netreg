package registry

import (
	"testing"
	"time"

	"github.com/Ohgwen/on-netreg/internal/config"
	"github.com/Ohgwen/on-netreg/internal/db"
	"github.com/Ohgwen/on-netreg/internal/unifi"
)

var testDNSConfig = config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}"}

const testZone = "lan.example.com"

// fixedZone returns a ZoneResolver that always resolves to the given zone,
// with no network mapping and no known lease time.
func fixedZone(zone string) ZoneResolver {
	return func(unifi.NetworkClient) NetworkInfo {
		return NetworkInfo{Zone: zone}
	}
}

func TestReconcileCreatesNewDevice(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(result.Devices))
	}
	if result.Devices[0].Hostname != "laptop" {
		t.Errorf("hostname = %q, want laptop", result.Devices[0].Hostname)
	}
	if result.Devices[0].ControllerID != 1 {
		t.Errorf("controllerID = %d, want 1", result.Devices[0].ControllerID)
	}
	if result.Devices[0].Zone != testZone {
		t.Errorf("zone = %q, want %q", result.Devices[0].Zone, testZone)
	}
	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeCreate {
		t.Fatalf("expected 1 create change, got %+v", result.Changes)
	}
	if result.Changes[0].Zone != testZone {
		t.Errorf("change zone = %q, want %q", result.Changes[0].Zone, testZone)
	}
}

func TestReconcileNoChangeWhenNothingChanged(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no changes, got %+v", result.Changes)
	}
	if !result.Devices[0].LastSeen.Equal(now) {
		t.Errorf("expected LastSeen updated to now")
	}
}

// A device already registered under one controller (e.g. it roamed to
// another site, or the controller config was re-added) must be reassigned
// in place when a different controller now reports it -- not treated as a
// brand-new device. devices.mac is globally unique, so the caller is
// expected to have looked the row up across controllers and passed it in
// existing; Reconcile's job is to update it (preserving its ID) rather than
// emit a second device with the same MAC, which would collide on insert.
func TestReconcileReassignsDeviceSeenUnderDifferentController(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		ID:              7,
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		ControllerID:    1,
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 2, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(result.Devices))
	}
	if result.Devices[0].ID != 7 {
		t.Errorf("expected existing row's ID 7 preserved, got %d", result.Devices[0].ID)
	}
	if result.Devices[0].ControllerID != 2 {
		t.Errorf("controllerID = %d, want 2 (reassigned)", result.Devices[0].ControllerID)
	}
	if len(result.Changes) != 0 {
		t.Errorf("expected no DNS changes (nothing else changed), got %+v", result.Changes)
	}
}

func TestReconcileUpdatesOnIPChange(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.50",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeUpdate {
		t.Fatalf("expected 1 update change, got %+v", result.Changes)
	}
	if result.Changes[0].IPAddress != "192.168.1.100" {
		t.Errorf("new IP = %q, want 192.168.1.100", result.Changes[0].IPAddress)
	}
	if result.Changes[0].PreviousIPAddress != "192.168.1.50" {
		t.Errorf("previous IP = %q, want 192.168.1.50", result.Changes[0].PreviousIPAddress)
	}
}

func TestReconcileZoneChangeEmitsDeleteAndCreate(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            "old.example.com",
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone("new.example.com"), nil)

	if len(result.Changes) != 2 {
		t.Fatalf("expected 2 changes (delete+create), got %+v", result.Changes)
	}
	if result.Changes[0].Kind != ChangeDelete || result.Changes[0].PreviousZone != "old.example.com" {
		t.Errorf("expected delete from old zone, got %+v", result.Changes[0])
	}
	if result.Changes[1].Kind != ChangeCreate || result.Changes[1].Zone != "new.example.com" {
		t.Errorf("expected create in new zone, got %+v", result.Changes[1])
	}
}

func TestReconcileExcludedDeviceNeverSynced(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:      "10:bb:cc:dd:ee:01",
		Hostname: "laptop",
		Zone:     testZone,
		Excluded: true,
		LastSeen: now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no changes for excluded device, got %+v", result.Changes)
	}
	if !result.Devices[0].Excluded {
		t.Errorf("expected device to remain excluded")
	}
}

func TestReconcileOverrideHostnameWins(t *testing.T) {
	now := time.Now()
	override := "my-custom-name"
	existing := []db.Device{{
		MAC:              "10:bb:cc:dd:ee:01",
		Hostname:         "laptop",
		Zone:             testZone,
		OverrideHostname: &override,
		IPAddress:        "192.168.1.100",
		DNSRecordSynced:  true,
		LastSeen:         now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Hostname != "my-custom-name" {
		t.Fatalf("expected update to override hostname, got %+v", result.Changes)
	}
}

func TestReconcileCollisionGetsDisambiguated(t *testing.T) {
	now := time.Now()
	clients := []unifi.NetworkClient{
		makeClient("10:bb:cc:dd:ee:01", "Laptop", ""),
		makeClient("10:bb:cc:dd:ee:02", "Laptop", ""),
	}

	result := Reconcile(now, 1, nil, clients, testDNSConfig, fixedZone(testZone), nil)

	names := map[string]bool{}
	for _, d := range result.Devices {
		names[d.Hostname] = true
	}
	if len(names) != 2 {
		t.Fatalf("expected 2 distinct hostnames, got %v", names)
	}
	if !names["laptop"] {
		t.Errorf("expected one device to keep the base name 'laptop', got %v", names)
	}
}

func TestReconcileSameNameDifferentZonesNotDisambiguated(t *testing.T) {
	now := time.Now()
	clients := []unifi.NetworkClient{
		makeClient("10:bb:cc:dd:ee:01", "Laptop", ""),
		makeClient("10:bb:cc:dd:ee:02", "Laptop", ""),
	}
	zones := map[string]string{
		"10:bb:cc:dd:ee:01": "lan.example.com",
		"10:bb:cc:dd:ee:02": "iot.example.com",
	}
	resolver := func(c unifi.NetworkClient) NetworkInfo {
		return NetworkInfo{Zone: zones[c.MAC]}
	}

	result := Reconcile(now, 1, nil, clients, testDNSConfig, resolver, nil)

	for _, d := range result.Devices {
		if d.Hostname != "laptop" {
			t.Errorf("expected hostname 'laptop' unchanged across zones, got %q for %s", d.Hostname, d.MAC)
		}
	}
}

func TestReconcileDoesNotRemoveByDefaultWhenAbsent(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		DNSRecordSynced: true,
		LastSeen:        now.Add(-30 * 24 * time.Hour),
	}}

	result := Reconcile(now, 1, existing, nil, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no removal by default (remove_after_absence_days=0), got %+v", result.Changes)
	}
}

func TestReconcileRemovesAfterConfiguredAbsence(t *testing.T) {
	now := time.Now()
	cfg := config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}", RemoveAfterAbsenceDays: 7}
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		DNSRecordSynced: true,
		LastSeen:        now.Add(-10 * 24 * time.Hour),
	}}

	result := Reconcile(now, 1, existing, nil, cfg, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeDelete {
		t.Fatalf("expected 1 delete change, got %+v", result.Changes)
	}
}

func TestReconcileDoesNotRemoveBeforeAbsenceThreshold(t *testing.T) {
	now := time.Now()
	cfg := config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}", RemoveAfterAbsenceDays: 7}
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		DNSRecordSynced: true,
		LastSeen:        now.Add(-3 * 24 * time.Hour),
	}}

	result := Reconcile(now, 1, existing, nil, cfg, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no removal before threshold, got %+v", result.Changes)
	}
}

func TestReconcileManagedDeviceNeverRemovedForAbsence(t *testing.T) {
	now := time.Now()
	cfg := config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}", RemoveAfterAbsenceDays: 7}
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "vpn-host",
		Zone:            testZone,
		IPAddress:       "192.168.1.50",
		AddressMode:     db.AddressStatic,
		AssignedIP:      "192.168.1.50",
		DNSRecordSynced: true,
		Managed:         true,
		LastSeen:        now.Add(-30 * 24 * time.Hour),
	}}

	result := Reconcile(now, 1, existing, nil, cfg, fixedZone(testZone), nil)

	for _, c := range result.Changes {
		if c.Kind == ChangeDelete {
			t.Fatalf("managed device should never be absence-deleted, got %+v", result.Changes)
		}
	}
}

// TestReconcileManagedStaticDevicePublishedWhileUnseen covers a managed,
// statically-addressed device netreg never sees connect directly (e.g. a
// VPN client UniFi doesn't report): its record is created from
// AssignedIP/ZoneOverride even though it's absent from every seen list.
func TestReconcileManagedStaticDevicePublishedWhileUnseen(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:          "10:bb:cc:dd:ee:02",
		Hostname:     "vpn-host",
		ZoneOverride: testZone,
		AddressMode:  db.AddressStatic,
		AssignedIP:   "10.9.0.5",
		Managed:      true,
	}}

	result := Reconcile(now, 1, existing, nil, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeCreate || result.Changes[0].IPAddress != "10.9.0.5" || result.Changes[0].Zone != testZone {
		t.Fatalf("expected a create at 10.9.0.5 in %s, got %+v", testZone, result.Changes)
	}
	if result.Devices[0].IPAddress != "10.9.0.5" || result.Devices[0].Zone != testZone {
		t.Errorf("device not updated: %+v", result.Devices[0])
	}
}

// TestReconcileManagedStaticDeviceUpdatedWhileUnseen covers the same device
// once it already has a record, needing an update (not a fresh create)
// when its assigned address changes while it's still unseen.
func TestReconcileManagedStaticDeviceUpdatedWhileUnseen(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:03",
		Hostname:        "vpn-host",
		Zone:            testZone,
		IPAddress:       "10.9.0.5",
		AddressMode:     db.AddressStatic,
		AssignedIP:      "10.9.0.6",
		Managed:         true,
		DNSRecordSynced: true,
	}}

	result := Reconcile(now, 1, existing, nil, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeUpdate || result.Changes[0].IPAddress != "10.9.0.6" {
		t.Fatalf("expected an update to 10.9.0.6, got %+v", result.Changes)
	}
}

// TestReconcileManagedDeviceNotPublishedWithoutZone covers a managed
// device that has never connected and has no pinned zone -- nothing to
// publish to yet, same as any other pending registration.
func TestReconcileManagedDeviceNotPublishedWithoutZone(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:         "10:bb:cc:dd:ee:04",
		Hostname:    "vpn-host",
		AddressMode: db.AddressStatic,
		AssignedIP:  "10.9.0.5",
		Managed:     true,
	}}

	result := Reconcile(now, 1, existing, nil, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no changes with no known zone, got %+v", result.Changes)
	}
}

func TestReconcileEstimatesLeaseExpiryForDHCPClient(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	resolver := func(unifi.NetworkClient) NetworkInfo {
		return NetworkInfo{Zone: testZone, LeaseSeconds: 3600}
	}

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, resolver, nil)

	dev := result.Devices[0]
	if dev.LeaseEstimatedExpiry == nil {
		t.Fatalf("expected an estimated lease expiry")
	}
	want := now.Add(time.Hour)
	if !dev.LeaseEstimatedExpiry.Equal(want) {
		t.Errorf("lease expiry = %v, want %v", dev.LeaseEstimatedExpiry, want)
	}
}

func TestReconcileNewClientWithNoIPIsTrackedButNotSynced(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	client.IP = ""

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no DNS changes for a client with no IP, got %+v", result.Changes)
	}
	if len(result.Devices) != 1 {
		t.Fatalf("expected the device to still be tracked, got %d", len(result.Devices))
	}
	if result.Devices[0].IPAddress != "" || result.Devices[0].DNSRecordSynced {
		t.Errorf("expected an untracked/unsynced device, got %+v", result.Devices[0])
	}
}

func TestReconcileNewClientWithMalformedIPIsNotSynced(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	client.IP = "not-an-ip"

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no DNS changes for a client with a malformed IP, got %+v", result.Changes)
	}
}

func TestReconcileTakesDownRecordWhenIPBecomesInvalid(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	client.IP = ""

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeDelete {
		t.Fatalf("expected 1 delete change, got %+v", result.Changes)
	}
	if result.Changes[0].PreviousIPAddress != "192.168.1.100" {
		t.Errorf("previous IP = %q, want 192.168.1.100", result.Changes[0].PreviousIPAddress)
	}
	// The stale IP is cleared, not kept, so the dashboard doesn't show an
	// address that no longer has a DNS record. (DNSRecordSynced itself is
	// set afterward by the engine from the apply outcome, not by Reconcile
	// -- see TestRunOnceTakesDownAndRecreatesRecordAsIPComesAndGoes.)
	if result.Devices[0].IPAddress != "" {
		t.Errorf("expected IPAddress to be cleared, got %q", result.Devices[0].IPAddress)
	}
}

func TestReconcileDoesNotRedeleteAlreadyUnsyncedDevice(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: false,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	client.IP = ""

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no changes for an already-unsynced device with no IP, got %+v", result.Changes)
	}
}

func TestReconcileRecreatesRecordWhenIPReturnsAfterBeingTakenDown(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.100",
		DNSRecordSynced: false, // record was previously taken down
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeCreate {
		t.Fatalf("expected 1 create change (not update), got %+v", result.Changes)
	}
	if result.Changes[0].IPAddress != "192.168.1.100" {
		t.Errorf("IP = %q, want 192.168.1.100", result.Changes[0].IPAddress)
	}
}

func TestHasValidIP(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.1": true,
		// IPv6 parses fine but isn't usable: the sync engine only ever
		// writes an A record, and Technitium rejects an IPv6 value there
		// with "Invalid IP address family" rather than treating it as
		// AAAA.
		"::1":         false,
		"2001:db8::1": false,
		"fe80::1":     false,
		"":            false,
		"not-an-ip":   false,
		"999.1.1.1":   false,
	}
	for ip, want := range cases {
		if got := HasValidIP(ip); got != want {
			t.Errorf("HasValidIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestReconcileSkipDNSSuppressesRecordForExistingDevice(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "10:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.50",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	skip := map[string]bool{"10:bb:cc:dd:ee:01": true}

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), skip)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no DNS changes for an identity-member device, got %+v", result.Changes)
	}
	if result.Devices[0].IPAddress != "192.168.1.100" {
		t.Errorf("expected IP to still be tracked, got %q", result.Devices[0].IPAddress)
	}
	if !result.Devices[0].LastSeen.Equal(now) {
		t.Errorf("expected LastSeen updated to now")
	}
}

func TestReconcileSkipDNSSuppressesRecordForNewDevice(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	skip := map[string]bool{"10:bb:cc:dd:ee:01": true}

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), skip)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no DNS changes for a brand-new identity-member device, got %+v", result.Changes)
	}
	if len(result.Devices) != 1 || result.Devices[0].IPAddress != "192.168.1.100" {
		t.Fatalf("expected the device to still be tracked with its IP, got %+v", result.Devices)
	}
}

func TestReconcileNoLeaseExpiryForFixedIPClient(t *testing.T) {
	now := time.Now()
	client := makeClient("10:bb:cc:dd:ee:01", "Laptop", "")
	client.IsFixedIP = true
	resolver := func(unifi.NetworkClient) NetworkInfo {
		return NetworkInfo{Zone: testZone, LeaseSeconds: 3600}
	}

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, resolver, nil)

	if result.Devices[0].LeaseEstimatedExpiry != nil {
		t.Errorf("expected no estimated lease expiry for a fixed-IP client")
	}
}

func TestReconcileNewDeviceWithPrivateMACIsTrackedButNotSynced(t *testing.T) {
	now := time.Now()
	// 0x8a has the U/L bit set: a locally administered / randomized MAC.
	client := makeClient("8a:bb:cc:dd:ee:01", "Phone", "")

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected no DNS changes for a brand-new private-MAC device, got %+v", result.Changes)
	}
	if len(result.Devices) != 1 {
		t.Fatalf("expected 1 tracked device, got %d", len(result.Devices))
	}
	dev := result.Devices[0]
	if !dev.Excluded {
		t.Errorf("expected a new private-MAC device to start excluded from DNS sync")
	}
	if dev.IPAddress != "192.168.1.100" {
		t.Errorf("expected the device to still be tracked with its IP, got %q", dev.IPAddress)
	}
}

func TestReconcileExistingPrivateMACDeviceKeepsSyncingOnceIncluded(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "8a:bb:cc:dd:ee:01",
		Hostname:        "phone",
		Zone:            testZone,
		IPAddress:       "192.168.1.50",
		DNSRecordSynced: true,
		Excluded:        false,
		FirstSeen:       now.Add(-time.Hour),
		LastSeen:        now.Add(-time.Hour),
	}}
	client := makeClient("8a:bb:cc:dd:ee:01", "Phone", "")
	client.IP = "192.168.1.51"

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 1 || result.Changes[0].Kind != ChangeUpdate {
		t.Fatalf("expected an already-included private-MAC device to keep syncing normally, got %+v", result.Changes)
	}
}

func TestReconcilePreRegisteredDeviceGetsRecordOnFirstConnection(t *testing.T) {
	override := "front-printer"
	pre := db.Device{ID: 1, MAC: "aa:bb:cc:dd:ee:01", Hostname: "front-printer", OverrideHostname: &override, Registered: true}
	now := time.Now()
	seen := []unifi.NetworkClient{makeClient("aa:bb:cc:dd:ee:01", "", "")}

	res := Reconcile(now, 7, []db.Device{pre}, seen, config.DNSConfig{FallbackPattern: "{vendor}-{macsuffix}"},
		func(unifi.NetworkClient) NetworkInfo { return NetworkInfo{Zone: "lan.example.com"} }, nil)

	if len(res.Changes) != 1 || res.Changes[0].Kind != ChangeCreate || res.Changes[0].Hostname != "front-printer" {
		t.Fatalf("changes = %+v, want one create for front-printer", res.Changes)
	}
	dev := res.Devices[0]
	if dev.ControllerID != 7 || dev.FirstSeen.IsZero() || !dev.LastSeen.Equal(now) {
		t.Errorf("device not adopted on first sight: %+v", dev)
	}
}

func TestReconcileZoneOverrideBeatsNetworkZone(t *testing.T) {
	resolve := func(unifi.NetworkClient) NetworkInfo { return NetworkInfo{Zone: "net.example.com"} }
	seen := []unifi.NetworkClient{makeClient("aa:bb:cc:dd:ee:02", "cam", "")}

	// Not yet published: created straight into the pinned zone.
	dev := db.Device{ID: 1, MAC: "aa:bb:cc:dd:ee:02", Hostname: "cam", ZoneOverride: "iot.example.com"}
	res := Reconcile(time.Now(), 1, []db.Device{dev}, seen, testDNSConfig, resolve, nil)
	if len(res.Changes) != 1 || res.Changes[0].Zone != "iot.example.com" || res.Devices[0].Zone != "iot.example.com" {
		t.Fatalf("got %+v", res.Changes)
	}

	// Already published in the network zone: moved (delete + create).
	dev.Zone, dev.DNSRecordSynced, dev.IPAddress = "net.example.com", true, "192.168.1.100"
	res = Reconcile(time.Now(), 1, []db.Device{dev}, seen, testDNSConfig, resolve, nil)
	if len(res.Changes) != 2 || res.Changes[0].Kind != ChangeDelete || res.Changes[0].PreviousZone != "net.example.com" ||
		res.Changes[1].Kind != ChangeCreate || res.Changes[1].Zone != "iot.example.com" {
		t.Errorf("expected move to pinned zone, got %+v", res.Changes)
	}
}

func TestReconcileStaticDeviceKeepsAssignedIP(t *testing.T) {
	now := time.Now()
	existing := []db.Device{{
		MAC:             "aa:bb:cc:dd:ee:01",
		Hostname:        "laptop",
		Zone:            testZone,
		IPAddress:       "192.168.1.10",
		AddressMode:     db.AddressStatic,
		AssignedIP:      "192.168.1.10",
		DNSRecordSynced: true,
		LastSeen:        now.Add(-time.Minute),
	}}
	// UniFi reports no address at all (e.g. only seen via /stat/alluser).
	client := makeClient("aa:bb:cc:dd:ee:01", "Laptop", "")
	client.IP = ""

	result := Reconcile(now, 1, existing, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	if len(result.Changes) != 0 {
		t.Fatalf("expected static device's record left alone, got %+v", result.Changes)
	}
	dev := result.Devices[0]
	if dev.IPAddress != "192.168.1.10" || dev.AddressMode != db.AddressStatic {
		t.Errorf("got IP %q mode %q, want 192.168.1.10 static", dev.IPAddress, dev.AddressMode)
	}
}

func TestReconcileMirrorsUnifiReservation(t *testing.T) {
	now := time.Now()
	client := makeClient("aa:bb:cc:dd:ee:01", "Laptop", "")
	client.IsFixedIP = true

	result := Reconcile(now, 1, nil, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)

	dev := result.Devices[0]
	if dev.AddressMode != db.AddressReserved || dev.AssignedIP != client.IP {
		t.Fatalf("got mode %q assigned %q, want reserved %s", dev.AddressMode, dev.AssignedIP, client.IP)
	}

	// Reservation removed in UniFi: the device drops back to DHCP.
	client.IsFixedIP = false
	result = Reconcile(now, 1, result.Devices, []unifi.NetworkClient{client}, testDNSConfig, fixedZone(testZone), nil)
	dev = result.Devices[0]
	if dev.AddressMode != db.AddressDHCP || dev.AssignedIP != "" {
		t.Fatalf("got mode %q assigned %q, want dhcp with no assigned IP", dev.AddressMode, dev.AssignedIP)
	}
}
