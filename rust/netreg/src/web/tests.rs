use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::ActiveValue::Set;

use crate::db::{device, unifi_network};
use crate::directory::{Directory, NotFound, User};
use crate::registry;
use crate::web::aliases::{create_alias, parse_alias};
use crate::web::addressing::{reservation_network, validate_assigned_ip};
use crate::web::register::{addressing_changed, register_device, RegisterInput};
use crate::web::{AppError, AppState};
use crate::unifi::NetworkClient;

struct FakeDirectory {
    users: HashMap<String, User>,
}

#[async_trait]
impl Directory for FakeDirectory {
    async fn search(&self, _query: &str) -> anyhow::Result<Vec<User>> {
        Ok(vec![])
    }
    async fn lookup(&self, username: &str) -> anyhow::Result<User> {
        self.users.get(username).cloned().ok_or_else(|| NotFound.into())
    }
}

async fn test_state() -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("creating temp dir");
    let path = dir.path().join("netreg.db");
    let conn = crate::db::open(&crate::config::DatabaseConfig { driver: "sqlite".into(), dsn: path.to_string_lossy().to_string() })
        .await
        .expect("opening test db");
    let mut users = HashMap::new();
    users.insert("alice".to_string(), User { username: "alice".into(), name: "Alice A".into(), email: "alice@example.com".into() });
    let directory: Option<Arc<dyn Directory>> = Some(Arc::new(FakeDirectory { users }));
    (AppState::for_test(conn, directory), dir)
}

async fn test_state_no_directory() -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("creating temp dir");
    let path = dir.path().join("netreg.db");
    let conn = crate::db::open(&crate::config::DatabaseConfig { driver: "sqlite".into(), dsn: path.to_string_lossy().to_string() })
        .await
        .expect("opening test db");
    (AppState::for_test(conn, None), dir)
}

fn input_err(e: &AppError) -> bool {
    matches!(e, AppError::Input(_))
}

#[tokio::test]
async fn register_new_device() {
    let (st, _tmp) = test_state().await;
    let (dev, existed) = register_device(&st, "admin", &RegisterInput { mac: "AA-BB-CC-DD-EE-01".into(), hostname: "Front Printer".into(), owner: "alice".into(), ..Default::default() })
        .await
        .unwrap();
    assert!(!existed);
    let got = device::Entity::find_by_id(dev.id).one(&st.conn).await.unwrap().unwrap();
    assert_eq!(got.mac, "aa:bb:cc:dd:ee:01");
    assert_eq!(got.effective_hostname(), "front-printer");
    assert_eq!(got.controller_id, 0);
    assert!(got.registered);
    assert_eq!(got.owner_username, "alice");
    assert_eq!(got.owner_name, "Alice A");
}

#[tokio::test]
async fn register_existing_device_changes_hostname_keeps_record() {
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let seen = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:02".into()),
        hostname: Set("old".into()),
        controller_id: Set(3),
        dns_record_synced: Set(true),
        excluded: Set(true),
        ip_address: Set("10.0.0.5".into()),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    };
    seen.insert(&st.conn).await.unwrap();

    let (dev, existed) = register_device(&st, "admin", &RegisterInput { mac: "aa:bb:cc:dd:ee:02".into(), hostname: "new-name".into(), ..Default::default() }).await.unwrap();
    assert!(existed);
    assert_eq!(dev.effective_hostname(), "new-name");
    assert!(!dev.excluded);
    assert_eq!(dev.controller_id, 3);
    // Must stay synced so the next reconcile issues an in-place update
    // rather than a create that would orphan the old record.
    assert!(dev.dns_record_synced);
    assert_eq!(device::Entity::find().count(&st.conn).await.unwrap(), 1);
}

#[tokio::test]
async fn register_validation() {
    let (st, _tmp) = test_state().await;
    let member = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:03".into()), controller_id: Set(0),
        hostname: Set("m".into()),
        identity_id: Set(Some(1)),
        first_seen: Set(crate::db::zero_time()),
        last_seen: Set(crate::db::zero_time()),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
        ..Default::default()
    };
    member.insert(&st.conn).await.unwrap();

    let cases: &[(&str, &str, &str, &str)] = &[
        ("bad mac", "nope", "x", ""),
        ("empty hostname", "aa:bb:cc:dd:ee:04", "  !!  ", ""),
        ("unknown owner", "aa:bb:cc:dd:ee:04", "x", "mallory"),
        ("identity member", "aa:bb:cc:dd:ee:03", "x", ""),
    ];
    for (name, mac, host, owner) in cases {
        let err = register_device(&st, "admin", &RegisterInput { mac: String::from(*mac), hostname: String::from(*host), owner: String::from(*owner), ..Default::default() })
            .await
            .unwrap_err();
        assert!(input_err(&err), "{name}: err = {err:?}, want Input");
    }
    let n = device::Entity::find().filter(device::Column::Mac.eq("aa:bb:cc:dd:ee:04")).count(&st.conn).await.unwrap();
    assert_eq!(n, 0, "invalid registration still created a device");
}

#[tokio::test]
async fn register_without_ldap_rejects_owner() {
    let (st, _tmp) = test_state_no_directory().await;
    let err = register_device(&st, "admin", &RegisterInput { mac: "aa:bb:cc:dd:ee:05".into(), hostname: "x".into(), owner: "alice".into(), ..Default::default() })
        .await
        .unwrap_err();
    assert!(input_err(&err));
}

#[tokio::test]
async fn create_alias_validation() {
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let a = device::ActiveModel { mac: Set("aa:bb:cc:dd:ee:10".into()), hostname: Set("web1".into()), zone: Set("lan".into()), controller_id: Set(0), first_seen: Set(now), last_seen: Set(now), created_at: Set(now), updated_at: Set(now), ..Default::default() }
        .insert(&st.conn)
        .await
        .unwrap();
    let b = device::ActiveModel { mac: Set("aa:bb:cc:dd:ee:11".into()), hostname: Set("web2".into()), zone: Set("lan".into()), controller_id: Set(0), first_seen: Set(now), last_seen: Set(now), created_at: Set(now), updated_at: Set(now), ..Default::default() }
        .insert(&st.conn)
        .await
        .unwrap();

    create_alias(&st, &a, "WWW", "admin").await.expect("valid alias rejected");

    for (name, dev, label) in [("blank", &a, " !! "), ("own hostname", &a, "web1"), ("other's hostname", &a, "web2"), ("duplicate", &a, "www"), ("other device alias", &b, "www")] {
        let err = create_alias(&st, dev, label, "admin").await.unwrap_err();
        assert!(input_err(&err), "{name}: err = {err:?}, want Input");
    }
}

#[tokio::test]
async fn register_zone_os_description() {
    let (st, _tmp) = test_state().await;
    let (dev, _) = register_device(
        &st,
        "admin",
        &RegisterInput { mac: "aa:bb:cc:dd:ee:30".into(), hostname: "cam".into(), zone: " IOT.example.com. ".into(), os: " Linux ".into(), description: "Garage camera".into(), ..Default::default() },
    )
    .await
    .unwrap();
    let got = device::Entity::find_by_id(dev.id).one(&st.conn).await.unwrap().unwrap();
    assert_eq!(got.zone_override, "iot.example.com");
    assert_eq!(got.os, "Linux");
    assert_eq!(got.description, "Garage camera");

    // Blank zone clears the pin.
    let (dev, _) = register_device(&st, "admin", &RegisterInput { mac: "aa:bb:cc:dd:ee:30".into(), hostname: "cam".into(), ..Default::default() }).await.unwrap();
    assert_eq!(dev.zone_override, "");
}

#[tokio::test]
async fn create_alias_fqdn() {
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let dev = device::ActiveModel { mac: Set("aa:bb:cc:dd:ee:40".into()), hostname: Set("web1".into()), zone: Set("lan.example.com".into()), controller_id: Set(0), first_seen: Set(now), last_seen: Set(now), created_at: Set(now), updated_at: Set(now), ..Default::default() }
        .insert(&st.conn)
        .await
        .unwrap();

    // Without a configured Technitium connection, the live-zones lookup is
    // unavailable, so only the device's own zone is recognized -- a
    // narrower check than Go's test (which fakes a live zone list), but it
    // still exercises the same bare-name/own-zone/unknown-zone paths.
    let cases: &[(&str, &str, &str, bool)] = &[("www", "www", "", true), ("Blog.LAN.example.com.", "blog", "", true), ("x.unknown.net", "", "", false), ("lan.example.com", "", "", false), ("bad_name.example.com", "", "", false)];
    for (input, want_label, want_zone, ok) in cases {
        let result = parse_alias(&st, &dev, input).await;
        if *ok {
            let (label, zone) = result.unwrap_or_else(|e| panic!("parse_alias({input:?}) failed: {e:?}"));
            assert_eq!(label, *want_label, "parse_alias({input:?})");
            assert_eq!(zone, *want_zone, "parse_alias({input:?})");
        } else {
            assert!(result.is_err(), "parse_alias({input:?}) = {result:?}, want error");
        }
    }
}

#[tokio::test]
async fn register_rename_is_applied_by_reconcile() {
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let seen = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:20".into()),
        hostname: Set("pgsql-01".into()),
        zone: Set("infra.example.com".into()),
        controller_id: Set(1),
        dns_record_synced: Set(true),
        ip_address: Set("10.0.0.11".into()),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();

    let (dev, _) = register_device(&st, "admin", &RegisterInput { mac: seen.mac.clone(), hostname: "on-db-01".into(), zone: "infra.example.com".into(), ..Default::default() }).await.unwrap();

    let client = NetworkClient { mac: seen.mac.clone(), ip: "10.0.0.11".into(), online: true, ..Default::default() };
    let cfg = crate::config::DnsConfig { fallback_pattern: "{vendor}-{macsuffix}".into(), remove_after_absence_days: 0 };
    let res = registry::reconcile(now, 1, &[dev], &[client], &cfg, |_| registry::NetworkInfo { zone: "infra.example.com".into(), ..Default::default() }, &Default::default());

    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].kind, registry::ChangeKind::Update);
    assert_eq!(res.changes[0].previous_hostname, "pgsql-01");
    assert_eq!(res.changes[0].hostname, "on-db-01");
}

// ---- addressing ----

async fn seen_device(st: &AppState, mac: &str) -> device::Model {
    let network = unifi_network::ActiveModel {
        controller_id: Set(1),
        unifi_network_id: Set("net1".into()),
        name: Set("IoT".into()),
        ip_subnet: Set("10.0.0.1/24".into()),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();
    let now = Utc::now();
    device::ActiveModel {
        mac: Set(mac.to_string()),
        hostname: Set("tv".into()),
        controller_id: Set(1),
        network_id: Set(Some(network.id)),
        ip_address: Set("10.0.0.20".into()),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn register_rejects_reservation_for_unseen_device() {
    let (st, _tmp) = test_state().await;
    let err = register_device(&st, "admin", &RegisterInput { mac: "aa:bb:cc:dd:ee:13".into(), hostname: "printer".into(), mode: "reserved".into(), ip: "10.0.0.60".into(), ..Default::default() })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("connect once"), "err = {err}");
}

#[tokio::test]
async fn register_allows_static_for_unseen_device() {
    let (st, _tmp) = test_state().await;
    let input = RegisterInput { mac: "aa:bb:cc:dd:ee:14".into(), hostname: "printer".into(), mode: "static".into(), ip: "10.0.0.61".into(), ..Default::default() };
    let (dev, _) = register_device(&st, "admin", &input).await.unwrap();
    let mode = input.mode.parse().ok();
    assert!(addressing_changed(&dev, mode, &input.ip));
}

#[tokio::test]
async fn reservation_uses_subnet_network() {
    let (st, _tmp) = test_state().await;
    let dev = seen_device(&st, "aa:bb:cc:dd:ee:13").await;
    unifi_network::ActiveModel {
        controller_id: Set(1),
        unifi_network_id: Set("net2".into()),
        name: Set("Cameras".into()),
        ip_subnet: Set("10.0.1.1/24".into()),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();

    let got = reservation_network(&st, &dev, "10.0.1.40").await.unwrap();
    assert_eq!(got.unifi_network_id, "net2");
}

#[tokio::test]
async fn static_address_must_be_in_known_subnet() {
    let (st, _tmp) = test_state().await;
    let dev = seen_device(&st, "aa:bb:cc:dd:ee:14").await;
    let err = validate_assigned_ip(&st, &dev, crate::db::AddressMode::Static, "172.16.0.5").await.unwrap_err();
    assert!(err.to_string().contains("isn't inside any known network"), "err = {err}");

    validate_assigned_ip(&st, &dev, crate::db::AddressMode::Static, "10.0.0.77").await.expect("address in a known subnet rejected");
}

// ---- full-router page rendering ----

#[tokio::test]
async fn pages_render() {
    use tower::ServiceExt;

    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:09".into()),
        hostname: Set("pre".into()),
        controller_id: Set(0),
        registered: Set(true),
        owner_username: Set("alice".into()),
        owner_name: Set("Alice A".into()),
        first_seen: Set(crate::db::zero_time()),
        last_seen: Set(crate::db::zero_time()),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();

    let router = crate::build_router(st);
    let cases: &[(&str, &str)] = &[
        ("/", "alice a"),
        ("/register", "assign to user"),
        ("/devices/1", "not connected yet"),
        ("/devices/1/history", "\"ip_address\""),
        ("/users/search?q=al", "[]"),
        ("/users/alice", "alice a"),
        ("/settings/", "default dns zone"),
        ("/settings/controllers", "add a controller"),
        ("/settings/technitium", "verification dns server"),
        ("/settings/ldap", "freeipa webui base url"),
        ("/settings/oauth", "redirect url"),
        ("/settings/zones", "settings"),
        ("/settings/identities", "settings"),
        ("/settings/api-keys", "settings"),
    ];
    for (path, want) in cases {
        let req = axum::http::Request::builder().uri(*path).body(axum::body::Body::empty()).unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8_lossy(&body).to_lowercase();
        assert_eq!(status, axum::http::StatusCode::OK, "GET {path}: body = {body}");
        assert!(body.contains(want), "GET {path}: missing {want:?}\n{body}");
    }
}

// ---- forget ----

#[tokio::test]
async fn forget_one_returns_error_when_dns_delete_fails() {
    // No Technitium connection is configured in the test DB, so
    // dns_client() itself fails -- the same "can't reach the live
    // server" outcome Go's test gets from a fake client whose
    // DeleteRecord always errors.
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let dev = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:07".into()),
        hostname: Set("printer".into()),
        zone: Set("example.com".into()),
        ip_address: Set("10.0.0.5".into()),
        dns_record_synced: Set(true),
        controller_id: Set(0),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();

    let err = crate::web::devices::forget_one(&st, &dev, "admin").await.unwrap_err();
    assert!(matches!(err, AppError::BadGateway(_) | AppError::Internal(_)), "err = {err:?}");

    // The device row is still removed -- decommissioning doesn't get
    // stuck on an unreachable DNS server.
    assert!(device::Entity::find_by_id(dev.id).one(&st.conn).await.unwrap().is_none());

    let events = crate::db::sync_event::Entity::find().filter(crate::db::sync_event::Column::Mac.eq(&dev.mac)).all(&st.conn).await.unwrap();
    assert_eq!(events.len(), 1);
    assert!(!events[0].success);
}

#[tokio::test]
async fn forget_one_succeeds_when_nothing_needs_a_live_delete() {
    // DNSRecordSynced is false (never published), so forget_one never
    // needs to reach a DNS server at all.
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    let dev = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:08".into()),
        hostname: Set("printer".into()),
        controller_id: Set(0),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();

    crate::web::devices::forget_one(&st, &dev, "admin").await.expect("forget_one should succeed with nothing to delete live");
}

// ---- JSON API, end to end through the real router + API-key middleware ----

fn authed_request(method: &str, uri: &str, body: &str, key: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {key}"))
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

fn plain_request(method: &str, uri: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder().method(method).uri(uri).body(axum::body::Body::empty()).unwrap()
}

async fn body_string(resp: axum::response::Response) -> String {
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8_lossy(&body).to_string()
}

#[tokio::test]
async fn api_list_and_get_device() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let (key, _) = crate::apikeys::generate(&st.conn, "test", "ci", crate::db::ApiKeyScope::Admin).await.unwrap();
    device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:01".into()),
        hostname: Set("printer".into()),
        registered: Set(true),
        controller_id: Set(0),
        first_seen: Set(crate::db::zero_time()),
        last_seen: Set(crate::db::zero_time()),
        created_at: Set(Utc::now()),
        updated_at: Set(Utc::now()),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();
    let router = crate::build_router(st);

    let resp = router.clone().oneshot(authed_request("GET", "/api/v1/devices", "", &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = body_string(resp).await;
    let devices: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(devices.len(), 1, "body = {body}");

    let resp = router.clone().oneshot(authed_request("GET", "/api/v1/devices/1", "", &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert!(body_string(resp).await.contains("printer"));

    let resp = router.clone().oneshot(authed_request("GET", "/api/v1/devices/999", "", &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn api_register_device() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let (key, _) = crate::apikeys::generate(&st.conn, "test", "ci", crate::db::ApiKeyScope::DeviceWrite).await.unwrap();
    let router = crate::build_router(st.clone());

    let resp = router.oneshot(authed_request("POST", "/api/v1/register", r#"{"mac":"aa:bb:cc:dd:ee:02","hostname":"new-device"}"#, &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::CREATED, "body = {}", body_string(resp).await);

    // The actor for an API-key-authenticated request is the key's own
    // `name` ("test" here, from apikeys::generate's second argument) --
    // matching main.rs's real precedence (API key name wins over any
    // session), not the key's `created_by` ("ci").
    let dev = device::Entity::find().filter(device::Column::Mac.eq("aa:bb:cc:dd:ee:02")).one(&st.conn).await.unwrap().unwrap();
    assert_eq!(dev.effective_hostname(), "new-device");
    assert_eq!(dev.registered_by, "test");

    let events = crate::db::sync_event::Entity::find().filter(crate::db::sync_event::Column::Mac.eq(&dev.mac)).all(&st.conn).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, "test");
}

#[tokio::test]
async fn api_toggle_exclude_and_forget() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let (key, _) = crate::apikeys::generate(&st.conn, "test", "ci", crate::db::ApiKeyScope::DeviceWrite).await.unwrap();
    let now = Utc::now();
    let dev = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:03".into()),
        hostname: Set("tv".into()),
        controller_id: Set(0),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();
    let router = crate::build_router(st.clone());

    let resp = router.clone().oneshot(authed_request("POST", "/api/v1/devices/1/exclude", r#"{"excluded":true}"#, &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "body = {}", body_string(resp).await);
    let got = device::Entity::find_by_id(dev.id).one(&st.conn).await.unwrap().unwrap();
    assert!(got.excluded);

    let resp = router.oneshot(authed_request("POST", "/api/v1/devices/1/forget", "", &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "body = {}", body_string(resp).await);
    assert!(device::Entity::find_by_id(dev.id).one(&st.conn).await.unwrap().is_none());
}

#[tokio::test]
async fn api_toggle_managed_requires_static() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let (key, _) = crate::apikeys::generate(&st.conn, "test", "ci", crate::db::ApiKeyScope::DeviceWrite).await.unwrap();
    let now = Utc::now();
    let dev = device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:05".into()),
        hostname: Set("vpn-host".into()),
        address_mode: Set(crate::db::AddressMode::Dhcp),
        controller_id: Set(0),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();
    let router = crate::build_router(st.clone());

    let resp = router.clone().oneshot(authed_request("POST", "/api/v1/devices/1/managed", r#"{"managed":true}"#, &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "body = {}", body_string(resp).await);

    let mut active: device::ActiveModel = dev.into();
    active.address_mode = Set(crate::db::AddressMode::Static);
    active.assigned_ip = Set("10.0.0.5".into());
    active.update(&st.conn).await.unwrap();

    let resp = router.oneshot(authed_request("POST", "/api/v1/devices/1/managed", r#"{"managed":true}"#, &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "body = {}", body_string(resp).await);
    let got = device::Entity::find_by_id(1u32).one(&st.conn).await.unwrap().unwrap();
    assert!(got.managed);
}

#[tokio::test]
async fn api_scope_enforcement() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let now = Utc::now();
    device::ActiveModel {
        mac: Set("aa:bb:cc:dd:ee:06".into()),
        hostname: Set("printer".into()),
        controller_id: Set(0),
        first_seen: Set(now),
        last_seen: Set(now),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    }
    .insert(&st.conn)
    .await
    .unwrap();
    let router = crate::build_router(st.clone());

    let (read_key, _) = crate::apikeys::generate(&st.conn, "read", "ci", crate::db::ApiKeyScope::Read).await.unwrap();
    let resp = router.clone().oneshot(authed_request("POST", "/api/v1/devices/1/exclude", "{}", &read_key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN, "read key on device-write endpoint");

    let resp = router.clone().oneshot(authed_request("GET", "/api/v1/devices", "", &read_key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "read key on read endpoint");

    let (write_key, _) = crate::apikeys::generate(&st.conn, "write", "ci", crate::db::ApiKeyScope::DeviceWrite).await.unwrap();
    let resp = router.clone().oneshot(authed_request("POST", "/api/v1/devices/1/exclude", "{}", &write_key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "device_write key on device-write endpoint");

    let resp = router.oneshot(plain_request("GET", "/api/v1/devices")).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED, "no key");
}

#[tokio::test]
async fn api_unauthorized_path_is_404_json() {
    use tower::ServiceExt;
    let (st, _tmp) = test_state().await;
    let (key, _) = crate::apikeys::generate(&st.conn, "test", "ci", crate::db::ApiKeyScope::Admin).await.unwrap();
    let router = crate::build_router(st);

    let resp = router.oneshot(authed_request("GET", "/api/v1/nope", "", &key)).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    assert!(body_string(resp).await.contains("\"error\""));
}

