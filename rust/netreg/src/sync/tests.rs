use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::ActiveValue::Set;

use crate::config::{self, TechnitiumConfig, UnifiConfig};
use crate::db::{self, device, device_alias, identity, identity_member, sync_event, unifi_controller, unifi_network};
use crate::settings;
use crate::technitium::{AddRecordRequest, DeleteRecordRequest, DnsRecord, UpdateRecordRequest};
use crate::unifi::{Network, NetworkClient};

use super::engine::{ip_change_detail, DnsClient, Engine, NewDnsClientFn, NewUnifiClientFn, UnifiClient};
use super::records::ErrNothingToRepair;

/// Each test gets its own real (tempfile-backed) SQLite database, so state
/// from one test can't leak into the next and pool connections all agree on
/// what's in it -- a `:memory:` DSN run through sqlx's connection pool is
/// prone to each pooled connection seeing its own private, empty database.
/// The returned `TempDir` must be kept alive for as long as `conn` is used.
async fn test_db() -> (DatabaseConnection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("creating temp dir");
    let path = dir.path().join("netreg.db");
    let conn = db::open(&crate::config::DatabaseConfig {
        driver: "sqlite".into(),
        dsn: path.to_string_lossy().to_string(),
    })
    .await
    .expect("opening test db");
    (conn, dir)
}

async fn seed_app_settings(conn: &DatabaseConnection) {
    let now = Utc::now();
    db::app_settings::ActiveModel {
        id: Set(1),
        default_zone: Set(String::new()),
        fallback_pattern: Set("{vendor}-{macsuffix}".into()),
        remove_after_absence_days: Set(0),
        poll_interval_secs: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(conn)
    .await
    .unwrap();
}

async fn seed_technitium(conn: &DatabaseConnection) {
    let now = Utc::now();
    db::technitium_settings::ActiveModel {
        id: Set(1),
        base_url: Set("http://technitium.test".into()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(conn)
    .await
    .unwrap();
}

async fn seed_controller(conn: &DatabaseConnection, default_zone: &str) -> unifi_controller::Model {
    let now = Utc::now();
    unifi_controller::ActiveModel {
        name: Set("default".into()),
        base_url: Set("https://udm.local".into()),
        site: Set("default".into()),
        default_zone: Set(default_zone.to_string()),
        enabled: Set(true),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(conn)
    .await
    .unwrap()
}

async fn insert_device(conn: &DatabaseConnection, dev: device::Model) -> device::Model {
    let mut active: device::ActiveModel = dev.into();
    active.id = sea_orm::ActiveValue::NotSet;
    active.insert(conn).await.unwrap()
}

fn make_client(mac: &str, name: &str, ip: &str) -> NetworkClient {
    NetworkClient { mac: mac.into(), name: name.into(), ip: ip.into(), ..Default::default() }
}

struct FakeUnifi {
    clients: Vec<NetworkClient>,
    networks: Option<Vec<Network>>,
}
impl FakeUnifi {
    fn new(clients: Vec<NetworkClient>) -> Self {
        FakeUnifi { clients, networks: None }
    }
}
#[async_trait]
impl UnifiClient for FakeUnifi {
    async fn fetch_clients(&self) -> anyhow::Result<Vec<NetworkClient>> {
        Ok(self.clients.clone())
    }
    async fn fetch_networks(&self) -> anyhow::Result<Option<Vec<Network>>> {
        Ok(self.networks.clone())
    }
}

struct MutableUnifi {
    clients: StdMutex<Vec<NetworkClient>>,
}
#[async_trait]
impl UnifiClient for MutableUnifi {
    async fn fetch_clients(&self) -> anyhow::Result<Vec<NetworkClient>> {
        Ok(self.clients.lock().unwrap().clone())
    }
}

#[derive(Default)]
struct FakeDns {
    add_calls: StdMutex<Vec<AddRecordRequest>>,
    update_calls: StdMutex<Vec<UpdateRecordRequest>>,
    delete_calls: StdMutex<Vec<DeleteRecordRequest>>,
    ptr_calls: StdMutex<HashMap<String, String>>,
    add_err: Option<String>,
    delete_err: Option<String>,
    get_records_err: Option<String>,
    records: HashMap<String, Vec<DnsRecord>>,
}

#[async_trait]
impl DnsClient for FakeDns {
    async fn add_record(&self, r: &AddRecordRequest) -> anyhow::Result<()> {
        self.add_calls.lock().unwrap().push(r.clone());
        match &self.add_err {
            Some(e) => Err(anyhow::anyhow!(e.clone())),
            None => Ok(()),
        }
    }
    async fn update_record(&self, r: &UpdateRecordRequest) -> anyhow::Result<()> {
        self.update_calls.lock().unwrap().push(r.clone());
        Ok(())
    }
    async fn delete_record(&self, r: &DeleteRecordRequest) -> anyhow::Result<()> {
        self.delete_calls.lock().unwrap().push(r.clone());
        match &self.delete_err {
            Some(e) => Err(anyhow::anyhow!(e.clone())),
            None => Ok(()),
        }
    }
    async fn set_ptr(&self, ip: &str, name: &str, _ttl: i32) -> anyhow::Result<()> {
        self.ptr_calls.lock().unwrap().insert(ip.to_string(), name.to_string());
        Ok(())
    }
    async fn get_records(&self, domain: &str, zone: &str, _list_zone: bool) -> anyhow::Result<Vec<DnsRecord>> {
        if let Some(e) = &self.get_records_err {
            return Err(anyhow::anyhow!(e.clone()));
        }
        Ok(self.records.get(&format!("{domain}\0{zone}")).cloned().unwrap_or_default())
    }
}

fn new_test_engine(conn: DatabaseConnection, dns: Arc<FakeDns>, uc: Arc<dyn UnifiClient>) -> Engine {
    let new_unifi: NewUnifiClientFn = Box::new(move |_: &UnifiConfig| Ok(uc.clone()));
    let new_dns: NewDnsClientFn = Box::new(move |_: &TechnitiumConfig| dns.clone() as Arc<dyn DnsClient>);
    Engine::new(conn, settings::key("test-secret"), config::Config::default(), new_unifi, new_dns)
}

fn dns_record(name: &str, rtype: &str, ip: &str) -> DnsRecord {
    let mut rdata = std::collections::BTreeMap::new();
    rdata.insert("ipAddress".to_string(), serde_json::json!(ip));
    DnsRecord { name: name.to_string(), r#type: rtype.to_string(), rdata, ..Default::default() }
}

#[tokio::test]
async fn run_once_creates_device_and_dns_record() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![make_client("10:bb:cc:dd:ee:01", "Laptop", "192.168.1.100")]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.run_once().await.unwrap();

    let devices = device::Entity::find().all(&conn).await.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].hostname, "laptop");
    assert!(devices[0].dns_record_synced);
    assert_eq!(devices[0].zone, "lan.example.com");

    let adds = dns.add_calls.lock().unwrap();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].domain, "laptop.lan.example.com");
}

#[tokio::test]
async fn run_once_marks_device_unsynced_on_dns_failure() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let dns = Arc::new(FakeDns { add_err: Some("technitium unreachable".into()), ..Default::default() });
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![make_client("10:bb:cc:dd:ee:01", "Laptop", "192.168.1.100")]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.run_once().await.unwrap();

    let devices = device::Entity::find().all(&conn).await.unwrap();
    assert_eq!(devices.len(), 1);
    assert!(!devices[0].dns_record_synced);
    assert!(!devices[0].last_sync_error.is_empty());

    let events = sync_event::Entity::find().all(&conn).await.unwrap();
    assert_eq!(events.len(), 1);
    assert!(!events[0].success);
    assert_eq!(events[0].actor, db::SYSTEM_ACTOR);
}

#[tokio::test]
async fn run_once_skips_excluded_device() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    let ctrl = seed_controller(&conn, "lan.example.com").await;

    let now = Utc::now();
    insert_device(
        &conn,
        device::Model {
            mac: "10:bb:cc:dd:ee:01".into(),
            controller_id: ctrl.id,
            hostname: "laptop".into(),
            zone: "lan.example.com".into(),
            excluded: true,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![make_client("10:bb:cc:dd:ee:01", "Laptop", "192.168.1.100")]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.run_once().await.unwrap();

    assert_eq!(dns.add_calls.lock().unwrap().len(), 0);
    assert_eq!(dns.update_calls.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn run_once_takes_down_and_recreates_record_as_ip_comes_and_goes() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let dns = Arc::new(FakeDns::default());
    let uc = Arc::new(MutableUnifi {
        clients: StdMutex::new(vec![make_client("10:bb:cc:dd:ee:01", "Laptop", "192.168.1.100")]),
    });
    let e = new_test_engine(conn.clone(), dns.clone(), uc.clone());

    // Cycle 1: device has an IP, gets created and marked synced.
    e.run_once().await.unwrap();
    let dev = device::Entity::find().one(&conn).await.unwrap().unwrap();
    assert!(dev.dns_record_synced);
    assert_eq!(dns.add_calls.lock().unwrap().len(), 1);

    // Cycle 2: the client loses its IP -- the record should come down.
    uc.clients.lock().unwrap()[0].ip = String::new();
    e.run_once().await.unwrap();
    let dev = device::Entity::find().one(&conn).await.unwrap().unwrap();
    assert!(!dev.dns_record_synced);
    assert_eq!(dns.delete_calls.lock().unwrap().len(), 1);

    // Cycle 3: the IP comes back -- the record should be (re)created, not
    // "updated" against a record that no longer exists.
    uc.clients.lock().unwrap()[0].ip = "192.168.1.100".into();
    e.run_once().await.unwrap();
    let dev = device::Entity::find().one(&conn).await.unwrap().unwrap();
    assert!(dev.dns_record_synced);
    assert_eq!(dns.add_calls.lock().unwrap().len(), 2);
    assert_eq!(dns.update_calls.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn run_once_logs_ip_change_in_device_history() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let dns = Arc::new(FakeDns::default());
    let uc = Arc::new(MutableUnifi {
        clients: StdMutex::new(vec![make_client("10:bb:cc:dd:ee:01", "Laptop", "192.168.1.100")]),
    });
    let e = new_test_engine(conn.clone(), dns.clone(), uc.clone());
    e.run_once().await.unwrap();

    // The client's lease changes to a different address -- the device's
    // History should say what changed, not just "update".
    uc.clients.lock().unwrap()[0].ip = "192.168.1.200".into();
    e.run_once().await.unwrap();

    let events = sync_event::Entity::find()
        .filter(sync_event::Column::Action.eq(sync_event::SyncEventAction::Update))
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail, "192.168.1.100 \u{2192} 192.168.1.200");
}

#[test]
fn ip_change_detail_describes_create_update_delete() {
    use crate::registry::{Change, ChangeKind};

    let create = Change { kind: ChangeKind::Create, record_type: "A".into(), ip_address: "10.0.0.5".into(), ..Default::default() };
    assert_eq!(ip_change_detail(&create, ""), "assigned 10.0.0.5");

    let update = Change {
        kind: ChangeKind::Update,
        record_type: "A".into(),
        ip_address: "10.0.0.9".into(),
        previous_ip_address: "10.0.0.4".into(),
        ..Default::default()
    };
    assert_eq!(ip_change_detail(&update, ""), "10.0.0.4 \u{2192} 10.0.0.9");

    let rename = Change {
        kind: ChangeKind::Update,
        record_type: "A".into(),
        hostname: "new-name".into(),
        zone: "lan.example.com".into(),
        ip_address: "10.0.0.9".into(),
        previous_ip_address: "10.0.0.9".into(),
        ..Default::default()
    };
    assert_eq!(ip_change_detail(&rename, ""), "renamed to new-name.lan.example.com");

    let delete = Change { kind: ChangeKind::Delete, record_type: "AAAA".into(), previous_ip_address: "2001:db8::1".into(), ..Default::default() };
    assert_eq!(ip_change_detail(&delete, ""), "AAAA: removed 2001:db8::1");

    let failed = Change { kind: ChangeKind::Create, record_type: "A".into(), ip_address: "10.0.0.5".into(), ..Default::default() };
    assert_eq!(ip_change_detail(&failed, "connection refused"), "assigned 10.0.0.5 (connection refused)");
}

#[tokio::test]
async fn run_once_no_op_with_no_controllers() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.run_once().await.unwrap();
    assert_eq!(dns.add_calls.lock().unwrap().len(), 0);
}

// A device that lives on one controller but is still in another
// controller's historical client list (offline, no IP) must not have its
// record deleted by that other controller's pass every cycle.
#[tokio::test]
async fn run_once_ignores_other_controllers_historical_client() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    let home = seed_controller(&conn, "lan.example.com").await;
    let knox = unifi_controller::ActiveModel {
        name: Set("knox".into()),
        base_url: Set("https://knox.local".into()),
        site: Set("default".into()),
        default_zone: Set("lan.example.com".into()),
        enabled: Set(true),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();

    const MAC: &str = "10:bb:cc:dd:ee:09";
    let now = Utc::now();
    insert_device(
        &conn,
        device::Model {
            mac: MAC.into(),
            hostname: "tablet".into(),
            zone: "lan.example.com".into(),
            controller_id: knox.id,
            ip_address: "10.3.0.5".into(),
            dns_record_synced: true,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;

    let dns = Arc::new(FakeDns::default());
    let home_url = home.base_url.clone();
    let knox_url = knox.base_url.clone();
    let new_unifi: NewUnifiClientFn = Box::new(move |c: &UnifiConfig| -> anyhow::Result<Arc<dyn UnifiClient>> {
        let client: Arc<dyn UnifiClient> = if c.base_url == home_url {
            Arc::new(FakeUnifi::new(vec![make_client(MAC, "tablet", "")]))
        } else if c.base_url == knox_url {
            let mut nc = make_client(MAC, "tablet", "10.3.0.5");
            nc.online = true;
            Arc::new(FakeUnifi::new(vec![nc]))
        } else {
            Arc::new(FakeUnifi::new(vec![]))
        };
        Ok(client)
    });
    let dns_for_fn = dns.clone();
    let new_dns: NewDnsClientFn = Box::new(move |_: &TechnitiumConfig| dns_for_fn.clone() as Arc<dyn DnsClient>);
    let e = Engine::new(conn.clone(), settings::key("test-secret"), config::Config::default(), new_unifi, new_dns);

    for _ in 0..2 {
        e.run_once().await.unwrap();
    }

    assert_eq!(dns.delete_calls.lock().unwrap().len(), 0);
    assert_eq!(dns.add_calls.lock().unwrap().len(), 0);
    assert_eq!(dns.update_calls.lock().unwrap().len(), 0);

    let got = device::Entity::find()
        .filter(device::Column::Mac.eq(MAC))
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.controller_id, knox.id);
    assert!(got.dns_record_synced);
}

#[tokio::test]
async fn kick_coalesces() {
    let (conn, _tmp) = test_db().await;
    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn, dns, uc);
    for _ in 0..5 {
        e.kick();
    }
    assert_eq!(e.kick_queue_len().await, 1);
}

// Networks are imported from the controller each cycle, and a device is
// placed on the network its address is in -- not the one UniFi names.
#[tokio::test]
async fn run_once_places_device_by_subnet_not_unifi_network() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let mut client = make_client("10:bb:cc:dd:ee:01", "Camera", "10.0.20.15");
    client.online = true;
    client.network_id = "lan-id".into();
    client.network = "LAN".into();
    let uc = FakeUnifi {
        clients: vec![client],
        networks: Some(vec![
            Network { id: "lan-id".into(), name: "LAN".into(), ip_subnet: "10.0.0.1/24".into(), ..Default::default() },
            Network { id: "iot-id".into(), name: "IoT".into(), ip_subnet: "10.0.20.1/24".into(), ..Default::default() },
        ]),
    };
    let dns = Arc::new(FakeDns::default());
    let e = new_test_engine(conn.clone(), dns.clone(), Arc::new(uc));

    e.run_once().await.unwrap();
    let mut iot = unifi_network::Entity::find()
        .filter(unifi_network::Column::UnifiNetworkId.eq("iot-id"))
        .one(&conn)
        .await
        .unwrap()
        .expect("IoT network not imported");
    let mut active: unifi_network::ActiveModel = iot.clone().into();
    active.zone = Set("iot.example.com".into());
    iot = active.update(&conn).await.unwrap();

    e.run_once().await.unwrap();

    let dev = device::Entity::find()
        .filter(device::Column::Mac.eq("10:bb:cc:dd:ee:01"))
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev.network_id, Some(iot.id));
    assert_eq!(dev.zone, "iot.example.com");
    assert_eq!(dev.unifi_network_name, "LAN");
}

// ---- identities ----

async fn seed_identity_member_device(conn: &DatabaseConnection, mac: &str, ctrl_id: u32, ip: &str, last_seen: chrono::DateTime<Utc>) {
    insert_device(
        conn,
        device::Model { mac: mac.into(), controller_id: ctrl_id, ip_address: ip.into(), last_seen, ..Default::default() },
    )
    .await;
}

#[tokio::test]
async fn run_once_identity_picks_highest_priority_member() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    let ctrl = seed_controller(&conn, "lan.example.com").await;

    let now = Utc::now();
    seed_identity_member_device(&conn, "10:bb:cc:dd:ee:01", ctrl.id, "192.168.1.10", now).await;
    seed_identity_member_device(&conn, "10:bb:cc:dd:ee:02", ctrl.id, "192.168.1.20", now).await;

    let ident = identity::ActiveModel {
        name: Set("laptop".into()),
        zone: Set("roam.example.com".into()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();
    identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set("10:bb:cc:dd:ee:01".into()), priority: Set(0), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();
    identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set("10:bb:cc:dd:ee:02".into()), priority: Set(1), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let mut e = new_test_engine(conn.clone(), dns.clone(), uc);
    e.is_alive_override = Some(Arc::new(|_: &str| true));

    e.run_once().await.unwrap();

    let adds = dns.add_calls.lock().unwrap();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].domain, "laptop.roam.example.com");
    assert_eq!(adds[0].ip_address, "192.168.1.10");
    drop(adds);

    let got = identity::Entity::find_by_id(ident.id).one(&conn).await.unwrap().unwrap();
    assert!(got.dns_record_synced);
    assert_eq!(got.active_mac, "10:bb:cc:dd:ee:01");
    assert!(got.last_verified_at.is_some());

    for d in device::Entity::find().all(&conn).await.unwrap() {
        assert!(!d.dns_record_synced, "identity member device {} should never sync its own record", d.mac);
    }
}

#[tokio::test]
async fn run_once_identity_fails_over_when_preferred_member_dead() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    let ctrl = seed_controller(&conn, "lan.example.com").await;

    let now = Utc::now();
    seed_identity_member_device(&conn, "10:bb:cc:dd:ee:01", ctrl.id, "192.168.1.10", now).await;
    seed_identity_member_device(&conn, "10:bb:cc:dd:ee:02", ctrl.id, "192.168.1.20", now).await;

    let ident = identity::ActiveModel {
        name: Set("laptop".into()),
        zone: Set("roam.example.com".into()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();
    identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set("10:bb:cc:dd:ee:01".into()), priority: Set(0), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();
    identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set("10:bb:cc:dd:ee:02".into()), priority: Set(1), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let mut e = new_test_engine(conn.clone(), dns.clone(), uc);
    e.is_alive_override = Some(Arc::new(|ip: &str| ip == "192.168.1.20"));

    e.run_once().await.unwrap();

    let adds = dns.add_calls.lock().unwrap();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].ip_address, "192.168.1.20");
}

#[tokio::test]
async fn run_once_identity_deletes_record_when_no_member_is_fresh() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    let ctrl = seed_controller(&conn, "lan.example.com").await;

    let stale = Utc::now() - chrono::Duration::days(30);
    seed_identity_member_device(&conn, "10:bb:cc:dd:ee:01", ctrl.id, "192.168.1.10", stale).await;

    let now = Utc::now();
    let ident = identity::ActiveModel {
        name: Set("laptop".into()),
        zone: Set("roam.example.com".into()),
        active_mac: Set("10:bb:cc:dd:ee:01".into()),
        ip_address: Set("192.168.1.10".into()),
        synced_hostname: Set("laptop".into()),
        dns_record_synced: Set(true),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();
    identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set("10:bb:cc:dd:ee:01".into()), priority: Set(0), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let mut e = new_test_engine(conn.clone(), dns.clone(), uc);
    e.is_alive_override = Some(Arc::new(|_: &str| true));

    e.run_once().await.unwrap();

    assert_eq!(dns.delete_calls.lock().unwrap().len(), 1);
    let got = identity::Entity::find_by_id(ident.id).one(&conn).await.unwrap().unwrap();
    assert!(!got.dns_record_synced);
    assert_eq!(got.active_mac, "");
}

#[tokio::test]
async fn run_once_no_identities_skips_identity_sync() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;
    seed_controller(&conn, "lan.example.com").await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn, dns, uc);
    e.run_once().await.unwrap();
}

// ---- PTR repair ----

#[tokio::test]
async fn repair_ptrs_fixes_only_stale_records() {
    let (conn, _tmp) = test_db().await;
    seed_app_settings(&conn).await;
    seed_technitium(&conn).await;

    let now = Utc::now();
    let rows = [
        // PTR already right: left alone.
        ("10:00:00:00:00:01", "on-db-01", "infra.example", "10.0.0.1", true, false),
        // Renamed before updates carried the PTR: rewritten.
        ("10:00:00:00:00:02", "on-util-01", "infra.example", "10.0.0.2", true, false),
        // No PTR at all: written.
        ("10:00:00:00:00:03", "cam", "sec.example", "10.0.0.3", true, false),
        // Two published names on one address: skipped as a conflict.
        ("10:00:00:00:00:04", "a", "lan.example", "10.0.0.4", true, false),
        ("10:00:00:00:00:05", "b", "lan.example", "10.0.0.4", true, false),
        // Not published: ignored.
        ("10:00:00:00:00:06", "off", "lan.example", "10.0.0.6", false, false),
        ("10:00:00:00:00:07", "excl", "lan.example", "10.0.0.7", true, true),
    ];
    for (mac, hostname, zone, ip, synced, excluded) in rows {
        insert_device(
            &conn,
            device::Model {
                mac: mac.into(),
                hostname: hostname.into(),
                zone: zone.into(),
                ip_address: ip.into(),
                dns_record_synced: synced,
                excluded,
                first_seen: now,
                last_seen: now,
                ..Default::default()
            },
        )
        .await;
    }

    let mut current: HashMap<String, Vec<String>> = HashMap::new();
    current.insert("10.0.0.1".into(), vec!["on-db-01.infra.example".into()]);
    current.insert("10.0.0.2".into(), vec!["ubuntu-misc.infra.example".into()]);

    struct FakeLookup {
        current: HashMap<String, Vec<String>>,
        looked: StdMutex<Vec<String>>,
    }
    #[async_trait]
    impl super::PtrLookup for FakeLookup {
        async fn lookup(&self, _dns_host: &str, ip: &str, _timeout: std::time::Duration) -> anyhow::Result<Vec<String>> {
            self.looked.lock().unwrap().push(ip.to_string());
            Ok(self.current.get(ip).cloned().unwrap_or_default())
        }
    }

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let mut e = new_test_engine(conn.clone(), dns.clone(), uc);
    let lookup = Arc::new(FakeLookup { current, looked: StdMutex::new(vec![]) });
    e.lookup_ptr = lookup.clone();

    let report = e.repair_ptrs().await.unwrap();

    let ptr_calls = dns.ptr_calls.lock().unwrap();
    assert_eq!(ptr_calls.get("10.0.0.2").unwrap(), "on-util-01.infra.example");
    assert_eq!(ptr_calls.get("10.0.0.3").unwrap(), "cam.sec.example");
    assert_eq!(ptr_calls.len(), 2);
    drop(ptr_calls);

    let mut looked = lookup.looked.lock().unwrap().clone();
    looked.sort();
    assert_eq!(looked, vec!["10.0.0.1".to_string(), "10.0.0.2".into(), "10.0.0.3".into()]);

    assert_eq!(report.checked, 3);
    assert_eq!(report.fixed.len(), 2);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.errors.len(), 0);
}

// ---- record repair ----

async fn seed_synced_device(conn: &DatabaseConnection, mac: &str, hostname: &str, zone: &str, ip: &str) {
    let now = Utc::now();
    insert_device(
        conn,
        device::Model {
            mac: mac.into(),
            hostname: hostname.into(),
            zone: zone.into(),
            ip_address: ip.into(),
            dns_record_synced: true,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;
}

#[tokio::test]
async fn repair_records_recreates_missing_record() {
    let (conn, _tmp) = test_db().await;
    seed_technitium(&conn).await;
    seed_synced_device(&conn, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50").await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    let report = e.repair_records().await.unwrap();
    assert_eq!(report.checked, 1);
    assert_eq!(report.fixed.len(), 1);
    let adds = dns.add_calls.lock().unwrap();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].ip_address, "192.168.1.50");
    drop(adds);

    let events = sync_event::Entity::find()
        .filter(sync_event::Column::Action.eq(sync_event::SyncEventAction::Repair))
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].success);
}

#[tokio::test]
async fn repair_records_leaves_matching_record_alone() {
    let (conn, _tmp) = test_db().await;
    seed_technitium(&conn).await;
    seed_synced_device(&conn, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50").await;

    let mut records = HashMap::new();
    records.insert(
        "laptop.lan.example.com\0lan.example.com".to_string(),
        vec![dns_record("laptop.lan.example.com", "A", "192.168.1.50")],
    );
    let dns = Arc::new(FakeDns { records, ..Default::default() });
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    let report = e.repair_records().await.unwrap();
    assert_eq!(report.fixed.len(), 0);
    assert_eq!(dns.add_calls.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn repair_device_record_fixes_one_device() {
    let (conn, _tmp) = test_db().await;
    seed_technitium(&conn).await;
    seed_synced_device(&conn, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50").await;

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.repair_device_record("10:bb:cc:dd:ee:01").await.unwrap();
    assert_eq!(dns.add_calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn repair_device_record_reports_nothing_to_repair() {
    let (conn, _tmp) = test_db().await;
    seed_technitium(&conn).await;
    seed_synced_device(&conn, "10:bb:cc:dd:ee:01", "laptop", "lan.example.com", "192.168.1.50").await;

    let mut records = HashMap::new();
    records.insert(
        "laptop.lan.example.com\0lan.example.com".to_string(),
        vec![dns_record("laptop.lan.example.com", "A", "192.168.1.50")],
    );
    let dns = Arc::new(FakeDns { records, ..Default::default() });
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    let err = e.repair_device_record("10:bb:cc:dd:ee:01").await.unwrap_err();
    assert!(err.downcast_ref::<ErrNothingToRepair>().is_some());
}

// ---- aliases ----

#[tokio::test]
async fn sync_aliases_lifecycle() {
    let (conn, _tmp) = test_db().await;
    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);
    let cfg = TechnitiumConfig { ttl: 300, ..Default::default() };

    let now = Utc::now();
    let dev = insert_device(
        &conn,
        device::Model {
            mac: "aa:bb:cc:dd:ee:01".into(),
            hostname: "web1".into(),
            zone: "lan.example.com".into(),
            dns_record_synced: true,
            controller_id: 1,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;
    let alias = device_alias::ActiveModel {
        device_id: Set(dev.id),
        label: Set("www".into()),
        created_at: Set(now),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();

    // Device has an A record: CNAME is created.
    e.sync_aliases(dns.as_ref(), &cfg).await.unwrap();
    {
        let adds = dns.add_calls.lock().unwrap();
        assert_eq!(adds.len(), 1);
        let add = &adds[0];
        assert_eq!(add.r#type, "CNAME");
        assert_eq!(add.domain, "www.lan.example.com");
        assert_eq!(add.cname, "web1.lan.example.com");
        assert_eq!(add.ttl, 300);
    }

    // Steady state: nothing more to do.
    e.sync_aliases(dns.as_ref(), &cfg).await.unwrap();
    assert_eq!(dns.add_calls.lock().unwrap().len(), 1);
    assert_eq!(dns.delete_calls.lock().unwrap().len(), 0);

    // Device renamed: old CNAME removed, new one points at the new name.
    let mut active: device::ActiveModel = dev.clone().into();
    active.hostname = Set("web2".into());
    active.update(&conn).await.unwrap();
    e.sync_aliases(dns.as_ref(), &cfg).await.unwrap();
    {
        let deletes = dns.delete_calls.lock().unwrap();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].domain, "www.lan.example.com");
        assert_eq!(deletes[0].r#type, "CNAME");
        let adds = dns.add_calls.lock().unwrap();
        assert_eq!(adds.len(), 2);
        assert_eq!(adds[1].cname, "web2.lan.example.com");
    }

    // Device loses its A record: CNAME comes down, alias row stays.
    let mut active: device::ActiveModel = device::Entity::find_by_id(dev.id).one(&conn).await.unwrap().unwrap().into();
    active.dns_record_synced = Set(false);
    active.update(&conn).await.unwrap();
    e.sync_aliases(dns.as_ref(), &cfg).await.unwrap();
    assert_eq!(dns.delete_calls.lock().unwrap().len(), 2);
    let got = device_alias::Entity::find_by_id(alias.id).one(&conn).await.unwrap().unwrap();
    assert!(!got.synced);

    // Device forgotten: alias row is cleaned up.
    device::Entity::delete_by_id(dev.id).exec(&conn).await.unwrap();
    e.sync_aliases(dns.as_ref(), &cfg).await.unwrap();
    let n = device_alias::Entity::find().count(&conn).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn sync_aliases_keeps_state_when_delete_fails() {
    let (conn, _tmp) = test_db().await;
    let now = Utc::now();
    let dev = insert_device(
        &conn,
        device::Model {
            mac: "aa:bb:cc:dd:ee:02".into(),
            hostname: "h".into(),
            zone: "z.example".into(),
            dns_record_synced: true,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;
    device_alias::ActiveModel { device_id: Set(dev.id), label: Set("a".into()), created_at: Set(now), ..Default::default() }
        .insert(&conn)
        .await
        .unwrap();

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);
    e.sync_aliases(dns.as_ref(), &TechnitiumConfig::default()).await.unwrap();

    let mut active: device::ActiveModel = device::Entity::find_by_id(dev.id).one(&conn).await.unwrap().unwrap().into();
    active.dns_record_synced = Set(false);
    active.update(&conn).await.unwrap();

    let dns_failing = Arc::new(FakeDns { delete_err: Some("deadline exceeded".into()), ..Default::default() });
    // Re-point the same alias row at a DNS client that fails deletes.
    e.sync_aliases(dns_failing.as_ref(), &TechnitiumConfig::default()).await.unwrap();

    let got = device_alias::Entity::find().one(&conn).await.unwrap().unwrap();
    assert!(got.synced);
    assert!(!got.last_sync_error.is_empty());
}

#[tokio::test]
async fn sync_aliases_uses_pinned_zone() {
    let (conn, _tmp) = test_db().await;
    let now = Utc::now();
    let dev = insert_device(
        &conn,
        device::Model {
            mac: "aa:bb:cc:dd:ee:03".into(),
            hostname: "web1".into(),
            zone: "lan.example.com".into(),
            dns_record_synced: true,
            first_seen: now,
            last_seen: now,
            ..Default::default()
        },
    )
    .await;
    device_alias::ActiveModel {
        device_id: Set(dev.id),
        label: Set("shop".into()),
        zone: Set("example.com".into()),
        created_at: Set(now),
        ..Default::default()
    }
    .insert(&conn)
    .await
    .unwrap();

    let dns = Arc::new(FakeDns::default());
    let uc: Arc<dyn UnifiClient> = Arc::new(FakeUnifi::new(vec![]));
    let e = new_test_engine(conn.clone(), dns.clone(), uc);

    e.sync_aliases(dns.as_ref(), &TechnitiumConfig::default()).await.unwrap();
    {
        let adds = dns.add_calls.lock().unwrap();
        assert_eq!(adds.len(), 1);
        assert_eq!(adds[0].domain, "shop.example.com");
        assert_eq!(adds[0].zone, "example.com");
        assert_eq!(adds[0].cname, "web1.lan.example.com");
    }

    // Removal targets the alias's own zone, not the device's.
    let mut active: device::ActiveModel = device::Entity::find_by_id(dev.id).one(&conn).await.unwrap().unwrap().into();
    active.dns_record_synced = Set(false);
    active.update(&conn).await.unwrap();
    e.sync_aliases(dns.as_ref(), &TechnitiumConfig::default()).await.unwrap();
    let deletes = dns.delete_calls.lock().unwrap();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].zone, "example.com");
    assert_eq!(deletes[0].domain, "shop.example.com");
}
