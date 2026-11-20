//! A client for the Technitium DNS Server HTTP API, used to keep DNS A
//! records in sync with the device registry.

mod client;
mod record;
mod types;
mod verify;

pub use client::{is_no_zone_error, reverse_ip, reverse_name, DnsClient};
pub use record::new_delete_request;
pub use types::{AddRecordRequest, DeleteRecordRequest, DnsRecord, UpdateRecordRequest, ZoneInfo};
pub use verify::{host_from_base_url, lookup_ptr, verify};
