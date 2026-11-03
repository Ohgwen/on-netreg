package db

import "time"

// Device is a network client tracked by the registry, keyed by MAC address.
type Device struct {
	ID uint `gorm:"primaryKey"`

	// MAC is normalized to lowercase colon-separated form, e.g. aa:bb:cc:dd:ee:ff.
	MAC string `gorm:"uniqueIndex;size:17;not null"`

	// Hostname is the DNS label currently in effect (after override/fallback resolution).
	Hostname string `gorm:"size:63;not null"`
	// UniFiName is the raw name/hostname UniFi reported for this client, if any.
	UniFiName string `gorm:"size:255"`
	// OverrideHostname, when set, takes precedence over the derived hostname.
	OverrideHostname *string `gorm:"size:63"`

	IPAddress string `gorm:"size:45"`

	// ControllerID is the UnifiController this device was last seen on.
	ControllerID uint `gorm:"not null;index"`

	// IdentityID, when set, means this device's MAC is a member of an
	// Identity: another MAC address speaks for it in DNS, and this device's
	// own record is intentionally never created/updated by the sync engine
	// (see internal/registry.Reconcile's skipDNS handling). Denormalized
	// from IdentityMember for cheap lookups from the dashboard/device pages.
	IdentityID *uint `gorm:"index"`
	// NetworkID, if set, is the UnifiNetwork (VLAN) this device is on,
	// decided by which known network's subnet contains its address (see
	// registry.NetworkMatcher). Nil when no known subnet contains it.
	NetworkID *uint
	// UniFiNetworkName is the raw network name as reported by the
	// controller. Display only: UniFi can report the wrong network, so it
	// never decides NetworkID.
	UniFiNetworkName string

	// Extended UniFi connection details, refreshed every sync cycle.
	// Wireless-only fields (Essid, RadioProto, Signal) are blank/zero for
	// wired clients, and SwPort is 0 for wireless ones.
	Essid         string
	RadioProto    string
	Signal        int
	SwPort        int
	UptimeSeconds int
	RxBytes       int64
	TxBytes       int64
	// Blocked reflects whether the UniFi controller is currently blocking
	// this client's network access.
	Blocked bool

	// Zone is the DNS zone the device's current DNS record actually lives
	// in (mirrors Hostname/IPAddress as "current synced state"), so a later
	// zone-mapping change can still locate and update/delete the old
	// record.
	Zone string

	// IsFixedIP reflects whether UniFi reports this client with a fixed-IP
	// DHCP reservation, as opposed to a dynamically leased address.
	IsFixedIP bool

	// AddressMode is how this device gets its address. Reserved and DHCP
	// mirror UniFi's fixed-IP setting every sync (UniFi is the source of
	// truth for reservations); Static is set only from netreg and means the
	// device configures AssignedIP itself, so DNS uses it regardless of what
	// UniFi reports.
	AddressMode AddressMode `gorm:"size:16;not null;default:dhcp"`
	// AssignedIP is the reserved (AddressReserved) or self-configured
	// (AddressStatic) address. Empty for AddressDHCP.
	AssignedIP string `gorm:"size:45"`
	// LeaseEstimatedExpiry is a best-effort estimate (LastSeen + the
	// client's network's configured DHCP lease time) for dynamic clients.
	// UniFi's local API does not reliably expose the true lease expiry, so
	// this is nil whenever the lease time isn't known.
	LeaseEstimatedExpiry *time.Time

	// Registered marks a device an admin registered by hand (possibly before
	// it ever connected, in which case ControllerID is 0 and FirstSeen/
	// LastSeen are zero until the sync engine first sees it).
	Registered   bool
	RegisteredBy string `gorm:"size:255"`

	// ZoneOverride, when set, pins the device's DNS zone regardless of which
	// network/VLAN it is on; blank means "follow the network's mapped zone".
	ZoneOverride string `gorm:"size:255"`
	// OS and Description are free-text notes entered at registration.
	OS          string `gorm:"size:100"`
	Description string `gorm:"size:500"`

	// Owner* is the directory (LDAP) user this device is assigned to. The
	// name/email are a snapshot taken at assignment time so the dashboard
	// doesn't need the directory to render.
	OwnerUsername string `gorm:"size:255;index"`
	OwnerName     string `gorm:"size:255"`
	OwnerEmail    string `gorm:"size:255"`

	// Excluded devices are tracked but never synced to DNS.
	Excluded bool `gorm:"not null;default:false"`

	// Managed devices with AddressMode Static have their DNS record
	// published and kept in sync every cycle from AssignedIP even while
	// UniFi doesn't currently report them connected (e.g. a VPN client),
	// and are never torn down by absence-based deletion (see
	// registry.Reconcile/shouldRemove). Meaningless for any other
	// AddressMode -- handlers must reject setting it otherwise.
	Managed bool `gorm:"not null;default:false"`

	// DNSRecordSynced reflects whether the current Hostname/IPAddress pair
	// has been successfully written to Technitium.
	DNSRecordSynced bool `gorm:"not null;default:false"`
	LastSyncError   string

	FirstSeen time.Time `gorm:"not null"`
	LastSeen  time.Time `gorm:"not null;index"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// EffectiveHostname returns the OverrideHostname if set, else Hostname.
func (d Device) EffectiveHostname() string {
	if d.OverrideHostname != nil && *d.OverrideHostname != "" {
		return *d.OverrideHostname
	}
	return d.Hostname
}

// OverrideValue returns the override hostname as a plain string, or "" if
// none is set. Templates can't dereference a *string directly.
func (d Device) OverrideValue() string {
	if d.OverrideHostname != nil {
		return *d.OverrideHostname
	}
	return ""
}

// DeviceAlias is an extra DNS name (a CNAME) pointing at a device's own
// hostname. It lives in Zone, or in the device's current zone when Zone is
// blank. The Synced* fields mirror what is
// actually in DNS right now, so a rename, a zone move or the device's
// record going away can locate and remove the old CNAME.
type DeviceAlias struct {
	ID uint `gorm:"primaryKey"`

	DeviceID uint `gorm:"not null;index;uniqueIndex:idx_alias_device_label_zone"`
	// Label is the name relative to the zone; it may have several labels
	// (e.g. "www.east" in zone "example.com").
	Label string `gorm:"size:253;not null;uniqueIndex:idx_alias_device_label_zone"`
	// Zone pins the alias to a zone other than the device's; blank means
	// "the device's current zone".
	Zone string `gorm:"size:255;not null;default:'';uniqueIndex:idx_alias_device_label_zone"`

	Synced       bool `gorm:"not null;default:false"`
	SyncedName   string
	SyncedTarget string
	SyncedZone   string
	// LastSyncError is the most recent DNS failure for this alias, cleared
	// on success.
	LastSyncError string

	CreatedBy string `gorm:"size:255"`
	CreatedAt time.Time
}

// AddressMode is how a device is addressed: a dynamic DHCP lease, a DHCP
// reservation (UniFi fixed IP), or a static address set on the device.
type AddressMode string

const (
	AddressDHCP     AddressMode = "dhcp"
	AddressReserved AddressMode = "reserved"
	AddressStatic   AddressMode = "static"
)

// Label is the human-readable name of the mode for templates.
func (m AddressMode) Label() string {
	switch m {
	case AddressReserved:
		return "DHCP reserved"
	case AddressStatic:
		return "Static"
	default:
		return "DHCP"
	}
}

type SyncEventAction string

const (
	SyncEventCreate SyncEventAction = "create"
	SyncEventUpdate SyncEventAction = "update"
	SyncEventDelete SyncEventAction = "delete"
	SyncEventError  SyncEventAction = "error"

	// Admin-driven actions, logged from the dashboard/settings handlers
	// rather than the sync engine.
	SyncEventOverride   SyncEventAction = "override"
	SyncEventExclude    SyncEventAction = "exclude"
	SyncEventInclude    SyncEventAction = "include"
	SyncEventManaged    SyncEventAction = "managed"
	SyncEventForget     SyncEventAction = "forget"
	SyncEventManualSync SyncEventAction = "manual_sync"
	SyncEventAddressing SyncEventAction = "addressing"
	SyncEventPushName   SyncEventAction = "push_name"
	SyncEventPTR        SyncEventAction = "ptr"
	// SyncEventRepair logs a record recreated because the live Technitium
	// state didn't match what netreg expected there (see Engine.RepairRecords).
	SyncEventRepair         SyncEventAction = "repair"
	SyncEventSettingsChange SyncEventAction = "settings_change"
	SyncEventRegister       SyncEventAction = "register"
	SyncEventAssign         SyncEventAction = "assign"
	SyncEventAlias          SyncEventAction = "alias"
	SyncEventDNSRecord      SyncEventAction = "dns_record"
	SyncEventNetwork        SyncEventAction = "network"
)

// APIKey authenticates a caller of /api/v1/... as a bearer token. Only the
// SHA-256 hash of the raw key is stored; the raw key is shown once, at
// creation, and can't be recovered afterwards.
type APIKey struct {
	ID uint `gorm:"primaryKey"`

	Name string `gorm:"size:255;not null"`
	// KeyPrefix is the first 8 characters of the raw key, kept so the
	// dashboard can show which key is which without storing the whole thing.
	KeyPrefix string `gorm:"size:8;not null"`
	// KeyHash is hex(sha256(raw key)), looked up on every API request.
	KeyHash string `gorm:"size:64;not null;uniqueIndex"`
	// Scope caps what this key can do (see APIKeyScope). Defaults to the
	// least-privileged tier, so a key created before scopes existed -- or
	// one some older client forgot to set a scope for -- never silently
	// ends up with admin access.
	Scope APIKeyScope `gorm:"size:16;not null;default:read"`

	CreatedBy  string `gorm:"size:255"`
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// APIKeyScope caps what an API key can do, checked on every /api/v1/...
// request (see internal/api/auth.APIKeyMiddleware and
// internal/api/handlers.requireScope).
type APIKeyScope string

const (
	// ScopeRead permits only GET endpoints.
	ScopeRead APIKeyScope = "read"
	// ScopeDeviceWrite additionally permits device mutations, alias
	// mutations, registration, and sync triggers -- day-to-day automation,
	// but not infrastructure config.
	ScopeDeviceWrite APIKeyScope = "device_write"
	// ScopeAdmin permits everything, including UniFi/Technitium
	// credentials, networks, identities, and API key management itself.
	ScopeAdmin APIKeyScope = "admin"
)

// apiKeyScopeRank orders scopes from least to most privileged, so Permits
// can do a simple "do I have at least as much as is needed" comparison.
var apiKeyScopeRank = map[APIKeyScope]int{
	ScopeRead:        0,
	ScopeDeviceWrite: 1,
	ScopeAdmin:       2,
}

// Valid reports whether s is one of the known scopes.
func (s APIKeyScope) Valid() bool {
	_, ok := apiKeyScopeRank[s]
	return ok
}

// Permits reports whether a key with scope s is allowed to perform an
// operation that requires at least need. An invalid/unrecognized scope
// never permits anything.
func (s APIKeyScope) Permits(need APIKeyScope) bool {
	have, ok := apiKeyScopeRank[s]
	if !ok {
		return false
	}
	want, ok := apiKeyScopeRank[need]
	return ok && have >= want
}

// SystemActor identifies sync-engine-driven events, as opposed to a
// specific logged-in user's display name/email.
const SystemActor = "system"

// SyncEvent is an append-only audit log entry: either a sync-loop action
// taken against a device's DNS record, or an admin action taken from the
// dashboard/settings UI. Together these form the unified audit log,
// filterable by device (MAC) or by user (Actor).
type SyncEvent struct {
	ID uint `gorm:"primaryKey"`

	DeviceID *uint
	MAC      string `gorm:"size:17;index"`

	Action  SyncEventAction `gorm:"size:32;not null"`
	Detail  string
	Success bool `gorm:"not null"`

	// Actor is SystemActor for sync-engine events, or the logged-in user's
	// display name/email for actions taken from the webapp.
	Actor string `gorm:"size:255;index;not null;default:system"`

	CreatedAt time.Time `gorm:"index"`
}
