use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};

use crate::addr::from_iroh_pubkey;
use crate::session::ConnectionManager;

#[derive(Clone, Debug)]
pub struct VpnProtocol {
    conn_mgr: ConnectionManager,
}

impl VpnProtocol {
    pub fn new(conn_mgr: ConnectionManager) -> Self {
        Self { conn_mgr }
    }
}

impl ProtocolHandler for VpnProtocol {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let remote = from_iroh_pubkey(connection.remote_id());
        tracing::debug!(peer = %remote, "accepted incoming vpn datagram connection");
        self.conn_mgr.register_connection(remote, connection);
        Ok(())
    }
}
