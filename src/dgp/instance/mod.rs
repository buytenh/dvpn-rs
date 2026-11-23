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
pub use direct_peer::{DirectPeer, DirectPeerGuard};
pub use listen::listen_peer;
pub use monitor::monitor;
pub use session::session;
use tokio::sync::{mpsc, watch};
pub use writer::writer;

use crate::{
    NodeId,
    dgp::instance::task::DgpCommand,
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
