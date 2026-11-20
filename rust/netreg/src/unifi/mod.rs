//! A client for the UniFi OS local Network API (UDM, UDM-Pro, Cloud
//! Gateway) used to fetch the current client list.

mod client;
mod clients;
mod networks;
mod types;
mod users;

pub use client::{new, Api};
pub use types::{Network, NetworkClient};
