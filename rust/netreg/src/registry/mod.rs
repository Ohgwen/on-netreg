//! Contains the pure hostname-derivation and reconciliation logic that
//! decides what DNS state should exist for a given set of UniFi clients. It
//! has no network or database dependencies so it can be exercised directly
//! in unit tests.

mod identity;
mod naming;
mod networks;
mod oui;
mod reconcile;

pub use identity::{select_active, MemberState};
pub use naming::sanitize_label;
pub use networks::NetworkMatcher;
pub use reconcile::{
    has_valid_ip, has_valid_ipv6, reconcile, Change, ChangeKind, NetworkInfo,
};
