use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::Path;
use ipnet::Ipv4Net;
use redb::{Database, ReadableTable, TableDefinition};

use rune_crypto::EndpointId;
use crate::error::{CoreError, Result};

const LEASES_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("leases");

pub struct IpPool {
    network: Ipv4Net,
    host_ip: Ipv4Addr,
    leases: HashMap<EndpointId, Ipv4Addr>,
    allocated_ips: BTreeMap<Ipv4Addr, EndpointId>,
    db: Option<Database>,
}

impl IpPool {
    pub fn new(cidr: &str, host_id: EndpointId, db_path: Option<&Path>) -> Result<Self> {
        let network: Ipv4Net = cidr
            .parse()
            .map_err(|e: ipnet::AddrParseError| CoreError::InvalidSubnet(e.to_string()))?;

        let mut hosts = network.hosts();
        let host_ip = hosts
            .next()
            .ok_or_else(|| CoreError::InvalidSubnet("subnet too small for host".into()))?;

        let mut leases = HashMap::new();
        let mut allocated_ips = BTreeMap::new();

        // Reserve host IP
        leases.insert(host_id, host_ip);
        allocated_ips.insert(host_ip, host_id);

        let mut db = None;
        if let Some(path) = db_path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(database) = Database::create(path) {
                // Load existing leases from redb
                if let Ok(read_txn) = database.begin_read() {
                    if let Ok(table) = read_txn.open_table(LEASES_TABLE) {
                        if let Ok(iter) = table.iter() {
                            for item in iter.flatten() {
                                let key_bytes = item.0.value();
                                let val_bytes = item.1.value();
                                if key_bytes.len() == 32 && val_bytes.len() == 4 {
                                    if let Ok(id) = EndpointId::from_slice(key_bytes) {
                                        let ip = Ipv4Addr::new(
                                            val_bytes[0],
                                            val_bytes[1],
                                            val_bytes[2],
                                            val_bytes[3],
                                        );
                                        if network.contains(&ip) && ip != host_ip {
                                            leases.insert(id, ip);
                                            allocated_ips.insert(ip, id);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                db = Some(database);
            }
        }

        Ok(Self {
            network,
            host_ip,
            leases,
            allocated_ips,
            db,
        })
    }

    pub fn host_ip(&self) -> Ipv4Addr {
        self.host_ip
    }

    pub fn prefix(&self) -> u8 {
        self.network.prefix_len()
    }

    pub fn cidr(&self) -> String {
        self.network.to_string()
    }

    pub fn allocate(&mut self, peer: EndpointId, requested: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
        // If peer already has an allocated IP, return it
        if let Some(&existing) = self.leases.get(&peer) {
            return Ok(existing);
        }

        // Check if requested IP is valid and available
        if let Some(req_ip) = requested {
            if self.network.contains(&req_ip)
                && req_ip != self.host_ip
                && !self.allocated_ips.contains_key(&req_ip)
            {
                self.record_lease(peer, req_ip)?;
                return Ok(req_ip);
            }
        }

        // Find next free IP in subnet
        for ip in self.network.hosts() {
            if ip == self.host_ip {
                continue;
            }
            if !self.allocated_ips.contains_key(&ip) {
                self.record_lease(peer, ip)?;
                return Ok(ip);
            }
        }

        Err(CoreError::IpPoolExhausted(self.network.to_string()))
    }

    pub fn release(&mut self, peer: EndpointId) -> Option<Ipv4Addr> {
        if let Some(ip) = self.leases.remove(&peer) {
            self.allocated_ips.remove(&ip);
            if let Some(db) = &self.db {
                if let Ok(write_txn) = db.begin_write() {
                    if let Ok(mut table) = write_txn.open_table(LEASES_TABLE) {
                        let _ = table.remove(peer.as_bytes().as_slice());
                    }
                    let _ = write_txn.commit();
                }
            }
            Some(ip)
        } else {
            None
        }
    }

    pub fn get_peer_ip(&self, peer: EndpointId) -> Option<Ipv4Addr> {
        self.leases.get(&peer).copied()
    }

    pub fn list_leases(&self) -> Vec<(EndpointId, Ipv4Addr)> {
        self.leases.iter().map(|(&id, &ip)| (id, ip)).collect()
    }

    fn record_lease(&mut self, peer: EndpointId, ip: Ipv4Addr) -> Result<()> {
        self.leases.insert(peer, ip);
        self.allocated_ips.insert(ip, peer);

        if let Some(db) = &self.db {
            let write_txn = db
                .begin_write()
                .map_err(|e| CoreError::Database(e.to_string()))?;
            {
                let mut table = write_txn
                    .open_table(LEASES_TABLE)
                    .map_err(|e| CoreError::Database(e.to_string()))?;
                table
                    .insert(peer.as_bytes().as_slice(), &ip.octets()[..])
                    .map_err(|e| CoreError::Database(e.to_string()))?;
            }
            write_txn
                .commit()
                .map_err(|e| CoreError::Database(e.to_string()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ip_allocation_and_reuse() {
        let host_id = EndpointId([1u8; 32]);
        let mut pool = IpPool::new("10.0.0.0/24", host_id, None).unwrap();

        assert_eq!(pool.host_ip(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(pool.prefix(), 24);

        let peer_b = EndpointId([2u8; 32]);
        let ip_b = pool.allocate(peer_b, None).unwrap();
        assert_eq!(ip_b, Ipv4Addr::new(10, 0, 0, 2));

        // Re-requesting returns the same lease
        assert_eq!(pool.allocate(peer_b, None).unwrap(), ip_b);

        let peer_c = EndpointId([3u8; 32]);
        let ip_c = pool.allocate(peer_c, None).unwrap();
        assert_eq!(ip_c, Ipv4Addr::new(10, 0, 0, 3));

        // Release and re-allocate
        pool.release(peer_b);
        let peer_d = EndpointId([4u8; 32]);
        let ip_d = pool.allocate(peer_d, None).unwrap();
        // Since 10.0.0.2 was freed, it can be leased to D
        assert_eq!(ip_d, Ipv4Addr::new(10, 0, 0, 2));
    }
}
