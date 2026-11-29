//! A client for the UniFi OS local Network API (UDM, UDM-Pro, Cloud
//! Gateway) used to fetch the current client list.

mod client;
mod clients;
mod devices;
mod networks;
mod types;
mod users;

pub use client::Api;
pub use types::{Network, NetworkClient};
