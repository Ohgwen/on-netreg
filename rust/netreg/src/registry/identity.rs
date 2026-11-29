use chrono::{DateTime, Utc};

use super::reconcile::has_valid_ip;

/// What [`select_active`] needs to know about one Identity member to decide
/// whether it's a viable candidate to back the shared DNS record.
#[derive(Debug, Clone)]
pub struct MemberState {
    pub mac: String,
    pub ip_address: String,
    pub last_seen: DateTime<Utc>,
    /// The member's configured priority (lower = tried first). Members
    /// must already be sorted by priority before being passed in.
    pub priority: i32,
}

/// Picks which Identity member should currently back the shared DNS record.
/// It walks `members` in priority order (the order they're passed in --
/// callers sort by priority beforehand) and returns the first one that has
/// a valid IP, was seen within `fresh_window` of `now`, and passes
/// `is_alive`. If no member passes `is_alive`, it falls back to the
/// highest-priority fresh candidate anyway (so the record doesn't go empty
/// just because a liveness probe failed), with the second return value
/// `true`. If no member has a valid, fresh IP at all, it returns `None`.
///
/// `is_alive` is injected so tests don't need a real network/ping; it's
/// only consulted for members that are otherwise valid candidates.
pub fn select_active(
    now: DateTime<Utc>,
    members: &[MemberState],
    fresh_window: chrono::Duration,
    is_alive: impl Fn(&str) -> bool,
) -> (Option<MemberState>, bool) {
    let mut fallback: Option<&MemberState> = None;

    for m in members {
        if !has_valid_ip(&m.ip_address) {
            continue;
        }
        if fresh_window > chrono::Duration::zero() && now.signed_duration_since(m.last_seen) > fresh_window {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(m);
        }
        if is_alive(&m.ip_address) {
            return (Some(m.clone()), false);
        }
    }

    match fallback {
        Some(m) => (Some(m.clone()), true),
        None => (None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn always_alive(_: &str) -> bool {
        true
    }
    fn never_alive(_: &str) -> bool {
        false
    }
    fn only_alive(target: &'static str) -> impl Fn(&str) -> bool {
        move |ip| ip == target
    }

    #[test]
    fn picks_highest_priority_alive_member() {
        let now = Utc::now();
        let members = vec![
            MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "192.168.1.10".into(), last_seen: now, priority: 0 },
            MemberState { mac: "10:bb:cc:dd:ee:02".into(), ip_address: "192.168.1.20".into(), last_seen: now, priority: 1 },
        ];
        let (active, fell_back) = select_active(now, &members, Duration::hours(1), always_alive);
        assert_eq!(active.unwrap().mac, "10:bb:cc:dd:ee:01");
        assert!(!fell_back);
    }

    #[test]
    fn falls_through_to_next_priority_when_first_is_dead() {
        let now = Utc::now();
        let members = vec![
            MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "192.168.1.10".into(), last_seen: now, priority: 0 },
            MemberState { mac: "10:bb:cc:dd:ee:02".into(), ip_address: "192.168.1.20".into(), last_seen: now, priority: 1 },
        ];
        let (active, fell_back) = select_active(now, &members, Duration::hours(1), only_alive("192.168.1.20"));
        assert_eq!(active.unwrap().mac, "10:bb:cc:dd:ee:02");
        assert!(!fell_back);
    }

    #[test]
    fn falls_back_to_highest_priority_when_none_alive() {
        let now = Utc::now();
        let members = vec![
            MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "192.168.1.10".into(), last_seen: now, priority: 0 },
            MemberState { mac: "10:bb:cc:dd:ee:02".into(), ip_address: "192.168.1.20".into(), last_seen: now, priority: 1 },
        ];
        let (active, fell_back) = select_active(now, &members, Duration::hours(1), never_alive);
        assert_eq!(active.unwrap().mac, "10:bb:cc:dd:ee:01");
        assert!(fell_back);
    }

    #[test]
    fn skips_stale_members() {
        let now = Utc::now();
        let members = vec![
            MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "192.168.1.10".into(), last_seen: now - Duration::hours(1), priority: 0 },
            MemberState { mac: "10:bb:cc:dd:ee:02".into(), ip_address: "192.168.1.20".into(), last_seen: now, priority: 1 },
        ];
        let (active, _) = select_active(now, &members, Duration::minutes(1), always_alive);
        assert_eq!(active.unwrap().mac, "10:bb:cc:dd:ee:02");
    }

    #[test]
    fn skips_invalid_ips() {
        let now = Utc::now();
        let members = vec![
            MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "".into(), last_seen: now, priority: 0 },
            MemberState { mac: "10:bb:cc:dd:ee:02".into(), ip_address: "192.168.1.20".into(), last_seen: now, priority: 1 },
        ];
        let (active, _) = select_active(now, &members, Duration::hours(1), always_alive);
        assert_eq!(active.unwrap().mac, "10:bb:cc:dd:ee:02");
    }

    #[test]
    fn returns_none_when_no_candidates() {
        let now = Utc::now();
        let members = vec![MemberState { mac: "10:bb:cc:dd:ee:01".into(), ip_address: "".into(), last_seen: now, priority: 0 }];
        let (active, fell_back) = select_active(now, &members, Duration::hours(1), always_alive);
        assert!(active.is_none());
        assert!(!fell_back);
    }
}
