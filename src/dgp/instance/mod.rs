/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024, 2026 Lennert Buytenhek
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
mod dns_server;
mod filter_builder;
mod listen;
mod local_addr_publisher;
mod local_lsa_updater;
mod monitor;
mod peer_interface;
mod route_builder;
mod session;
mod worker;
mod writer;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Error,
    net::Ipv6Addr,
    sync::{Arc, Mutex},
};

pub use connect::connect;
pub use dns_server::dns_server;
use filter_builder::filter_builder;
pub use listen::listen;
use local_addr_publisher::local_addr_publisher;
use local_lsa_updater::local_lsa_updater;
pub use monitor::monitor;
use openssl::pkey::{PKey, Private};
pub use peer_interface::PeerInterfaceHandle;
use route_builder::route_builder;
pub use session::session;
use tokio::sync::{mpsc, watch};
use tracing::debug;
use worker::{DgpCommand, dgp_worker};
pub use writer::writer;

use crate::{
    ConfigPeerType, NodeId, PeerType,
    lsa::{Lsa, PeerInfo, Valid, valid::Local},
    rib::{IngressFilter, LocRib},
};

#[derive(Clone)]
pub struct DgpInstance {
    local_id: NodeId,
    dgp_command_tx: mpsc::UnboundedSender<DgpCommand>,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
}

pub struct DgpInstanceState {
    loc_rib: LocRib,
    local_lsa: Lsa<Valid<Local>>,
    local_lsa_update_tx: watch::Sender<()>,
    ipv6_forwarding: bool,
    peer_interfaces: BTreeMap<u32, PeerInterface>,
    peers: BTreeMap<NodeId, Peer>,
    routes_installed: BTreeMap<Ipv6Addr, (u32, Arc<str>)>,
    route_rebuild_tx: watch::Sender<()>,
}

pub struct PeerInterface {
    itf: Arc<str>,
    peer_id: NodeId,
    metric: Option<u16>,
    config_peer_type: ConfigPeerType,
    dgp_session_up: bool,
    filter_versions: Vec<Arc<IngressFilter>>,
    ingress_filter_tx: watch::Sender<Arc<IngressFilter>>,
}

#[derive(Default)]
pub struct Peer {
    installed_lsa_params: Option<(u16, PeerType)>,
    interfaces: BTreeSet<u32>,
}

const METRIC_UNKNOWN: u16 = 10000;

impl DgpInstance {
    pub fn new(
        local_id: &NodeId,
        pkey: &PKey<Private>,
        node_name: Option<Box<str>>,
    ) -> (Self, impl Future<Output = !> + use<>) {
        let local_id = *local_id;

        let (dgp_command_tx, dgp_command_rx) = mpsc::unbounded_channel();

        let (local_lsa_update_tx, local_lsa_update_rx) = watch::channel(());

        let mut loc_rib = LocRib::new(local_id);

        let mut local_lsa = Lsa::<Valid<Local>>::new(pkey.clone(), node_name.as_deref());
        loc_rib.update_local_lsa(local_lsa.sign());

        let (route_rebuild_tx, route_rebuild_rx) = watch::channel(());

        let dgp_instance_state_handle = Arc::new(Mutex::new(DgpInstanceState {
            loc_rib,
            local_lsa,
            local_lsa_update_tx,
            ipv6_forwarding: false,
            peer_interfaces: BTreeMap::new(),
            peers: BTreeMap::new(),
            routes_installed: BTreeMap::new(),
            route_rebuild_tx,
        }));

        let dgp_instance = DgpInstance {
            local_id,
            dgp_command_tx,
            dgp_instance_state_handle: dgp_instance_state_handle.clone(),
        };

        let dgp_worker = dgp_worker(
            local_id,
            dgp_command_rx,
            local_lsa_update_rx,
            route_rebuild_rx,
            dgp_instance_state_handle,
        );

        (dgp_instance, dgp_worker)
    }

    fn start_connect(
        &self,
        ifindex: u32,
        peer_id: &NodeId,
        name: &Arc<str>,
        metric_oracle: impl Fn() -> Result<u16, Error> + Send + 'static,
    ) {
        self.dgp_command_tx
            .send(DgpCommand::StartConnect {
                ifindex,
                peer_id: *peer_id,
                name: name.clone(),
                metric_oracle: Box::from(metric_oracle),
            })
            .unwrap();
    }

    fn start_listen(
        &self,
        ifindex: u32,
        peer_id: &NodeId,
        name: &Arc<str>,
        metric_oracle: impl Fn() -> Result<u16, Error> + Send + 'static,
    ) {
        self.dgp_command_tx
            .send(DgpCommand::StartListen {
                ifindex,
                peer_id: *peer_id,
                name: name.clone(),
                metric_oracle: Box::from(metric_oracle),
            })
            .unwrap();
    }

    fn stop(&self, ifindex: u32) {
        self.dgp_command_tx
            .send(DgpCommand::Stop { ifindex })
            .unwrap();
    }
}

impl DgpInstanceState {
    fn set_dgp_session_state(&mut self, ifindex: u32, peer_id: &NodeId, state: bool) {
        if let Some(peer_interface) = self.peer_interfaces.get_mut(&ifindex) {
            peer_interface.dgp_session_up = state;

            self.check_update_peer_lsa_params(peer_id);

            let _ = self.route_rebuild_tx.send(());
        }
    }

    fn update_metric(
        &mut self,
        ifindex: u32,
        peer_id: &NodeId,
        metric: Option<u16>,
    ) -> Option<u16> {
        if let Some(peer_interface) = self.peer_interfaces.get_mut(&ifindex) {
            let previous_metric = peer_interface.metric;

            peer_interface.metric = metric;

            self.check_update_peer_lsa_params(peer_id);

            previous_metric
        } else {
            None
        }
    }

    fn check_update_all_lsa_params(&mut self) {
        let peer_ids = self.peers.keys().copied().collect::<Vec<NodeId>>();

        for peer_id in peer_ids {
            self.check_update_peer_lsa_params(&peer_id);
        }
    }

    fn check_update_peer_lsa_params(&mut self, peer_id: &NodeId) {
        let peer = self.peers.get_mut(peer_id).unwrap();

        let new_params = peer
            .interfaces
            .iter()
            .map(|ifindex| self.peer_interfaces.get(ifindex).unwrap())
            .filter_map(|peer_interface| {
                if peer_interface.dgp_session_up
                    && let Some(mut peer_type) = peer_interface.config_peer_type.peer_type()
                {
                    if !self.ipv6_forwarding {
                        peer_type = peer_type.remove_local_transit();
                    }

                    Some((peer_interface.metric.unwrap_or(METRIC_UNKNOWN), peer_type))
                } else {
                    None
                }
            })
            .reduce(|(a_metric, a_peer_type), (b_metric, b_peer_type)| {
                (a_metric.min(b_metric), a_peer_type.common(b_peer_type))
            });

        if peer.installed_lsa_params != new_params {
            debug!(
                ?peer_id,
                old = ?peer.installed_lsa_params,
                new = ?new_params,
                "updating LSA peer entry"
            );

            if let Some((metric, peer_type)) = new_params {
                self.local_lsa
                    .add_peer(peer_id, &PeerInfo { metric, peer_type });
            } else if peer.installed_lsa_params.is_some() {
                self.local_lsa.del_peer(peer_id);
            }

            peer.installed_lsa_params = new_params;

            self.schedule_local_lsa_update();
        }
    }
}
