//! Decides which network a device is on from its IP address alone: the
//! known network (imported from UniFi or added by hand) whose subnet most
//! specifically contains the address. UniFi's per-client network_id is
//! deliberately not used -- it can be stale or wrong (e.g. a client moved
//! VLANs but the controller still reports the old one), while the address a
//! device actually holds can't lie about its subnet.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::db::UnifiNetwork;

struct NetworkEntry {
    network: UnifiNetwork,
    subnet: IpNet,
    ones: u8,
}

pub struct NetworkMatcher {
    entries: Vec<NetworkEntry>,
}

impl NetworkMatcher {
    /// Indexes networks by subnet. A subnet is CIDR notation, either as
    /// UniFi reports it (the gateway address plus prefix, e.g.
    /// "10.0.20.1/24") or as an admin enters it ("10.0.20.0/24"). Networks
    /// with no or an unparseable subnet can never match and are skipped.
    pub fn new(networks: Vec<UnifiNetwork>) -> Self {
        let mut entries = Vec::new();
        for n in networks {
            if let Ok(subnet) = n.ip_subnet.parse::<IpNet>() {
                let ones = subnet.prefix_len();
                entries.push(NetworkEntry { network: n, subnet, ones });
            }
        }
        NetworkMatcher { entries }
    }

    /// Returns the network `ip` belongs to. The longest matching prefix
    /// wins; among equally specific subnets (the same range defined
    /// twice), a Manual network beats an imported one, then a network
    /// imported from `controller_id` (the console the device was seen on)
    /// beats one from another console, then the lowest ID wins so the
    /// answer is stable.
    pub fn r#match(&self, ip: &str, controller_id: i32) -> Option<UnifiNetwork> {
        let parsed: IpAddr = ip.parse().ok()?;
        let mut best: Option<&NetworkEntry> = None;
        for e in &self.entries {
            if !e.subnet.contains(&parsed) {
                continue;
            }
            if best.is_none() || better_match(e, best.unwrap(), controller_id) {
                best = Some(e);
            }
        }
        best.map(|e| e.network.clone())
    }
}

fn better_match(a: &NetworkEntry, b: &NetworkEntry, controller_id: i32) -> bool {
    if a.ones != b.ones {
        return a.ones > b.ones;
    }
    if a.network.manual != b.network.manual {
        return a.network.manual;
    }
    let a_local = a.network.controller_id == controller_id;
    let b_local = b.network.controller_id == controller_id;
    if a_local != b_local {
        return a_local;
    }
    a.network.id < b.network.id
}
