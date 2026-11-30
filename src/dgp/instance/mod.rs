/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024 Lennert Buytenhek
 *
 * This library is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version
 * 2.1 as published by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License version 2.1 for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License version 2.1 along with this library; if not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street - Fifth Floor,
 * Boston, MA 02110-1301, USA.
 */

mod connect;
mod direct_peer;
mod dns_server;
mod listen;
mod monitor;
mod session;
mod task;
mod writer;

use std::{
    collections::BTreeMap,
    net::Ipv6Addr,
    sync::{Arc, Mutex},
};

pub use connect::connect_peer;
pub use direct_peer::{DirectPeer, DirectPeerHandle};
pub use dns_server::dns_server;
pub use listen::listen_peer;
pub use monitor::monitor;
use openssl::pkey::{PKey, Private};
pub use session::session;
use tokio::sync::{mpsc, watch};
pub use writer::writer;

use crate::{
    NodeId,
    dgp::instance::task::{DgpCommand, dgp_task},
    lsa::{Lsa, Valid, valid::Local},
    rib::LocRib,
};

#[derive(Clone)]
pub struct DgpInstance {
    pub local_id: NodeId,
    pub dgp_command_tx: mpsc::Sender<DgpCommand>,
    pub local_lsa_update_tx: watch::Sender<()>,
    pub dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
}

pub struct DgpInstanceState {
    pub loc_rib: LocRib,
    pub local_lsa: Lsa<Valid<Local>>,
    pub peer_state: BTreeMap<NodeId, DirectPeer>,
    pub routes_installed: BTreeMap<Ipv6Addr, String>,
}

impl DgpInstance {
    pub fn new(
        local_id: &NodeId,
        pkey: &PKey<Private>,
        node_name: Option<&str>,
    ) -> (Self, impl Future<Output = ()> + use<>) {
        let local_id = *local_id;

        let (dgp_command_tx, dgp_command_rx) = mpsc::channel(1);

        let (local_lsa_update_tx, local_lsa_update_rx) = watch::channel(());

        let mut loc_rib = LocRib::new(local_id);

        let mut local_lsa = Lsa::<Valid<Local>>::new(pkey.clone(), node_name);
        loc_rib.update_local_lsa(local_lsa.sign());

        let dgp_instance_state_handle = Arc::new(Mutex::new(DgpInstanceState {
            loc_rib,
            local_lsa,
            peer_state: BTreeMap::new(),
            routes_installed: BTreeMap::new(),
        }));

        let dgp_instance = DgpInstance {
            local_id,
            dgp_command_tx,
            local_lsa_update_tx,
            dgp_instance_state_handle: dgp_instance_state_handle.clone(),
        };

        let task = dgp_task(
            local_id,
            node_name
                .map(str::to_owned)
                .unwrap_or_else(|| format!("z2bq{}", local_id)),
            dgp_command_rx,
            local_lsa_update_rx,
            dgp_instance_state_handle,
        );

        (dgp_instance, task)
    }
}
