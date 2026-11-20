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
pub use naming::{disambiguate, resolve, sanitize_label, taken_key};
pub use networks::NetworkMatcher;
pub use oui::vendor_for;
pub use reconcile::{
    has_valid_ip, reconcile, Change, ChangeKind, NetworkInfo, ReconcileResult,
};
