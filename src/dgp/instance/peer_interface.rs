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

use std::{collections::btree_map, io::Error, sync::Arc};

use tokio::sync::watch;
use tracing::debug;

use crate::{
    ConfigPeerType, NodeId,
    dgp::instance::{DgpInstance, PeerInterface},
    itf,
    rib::IngressFilter,
};

pub struct PeerInterfaceHandle<'a> {
    dgp_instance: &'a DgpInstance,
    ifindex: u32,
    itf: &'a str,
    peer_id: &'a NodeId,
}

impl DgpInstance {
    #[allow(clippy::too_many_arguments)]
    pub async fn new_peer_interface<'a>(
        &'a self,
        ifindex: u32,
        itf: &'a str,
        peer_id: &'a NodeId,
        name: &'a Arc<str>,
        connect: bool,
        config_peer_type: ConfigPeerType,
        metric_oracle: impl Fn() -> Result<u16, Error> + Send + 'static,
    ) -> (watch::Receiver<Arc<IngressFilter>>, PeerInterfaceHandle<'a>) {
        debug!("registering new peer interface");

        let ingress_filter_rx = {
            let dgp_instance_state = &mut *self.dgp_instance_state_handle.lock().unwrap();

            let mut filter_versions = Vec::with_capacity(3);

            let ingress_filter = Arc::new(IngressFilter::new(
                &dgp_instance_state.loc_rib,
                &self.local_id,
                peer_id,
                config_peer_type,
            ));

            filter_versions.push(ingress_filter.clone());

            let (ingress_filter_tx, ingress_filter_rx) = watch::channel(ingress_filter);

            assert!(
                dgp_instance_state
                    .peer_interfaces
                    .insert(
                        ifindex,
                        PeerInterface {
                            itf: itf.into(),
                            peer_id: *peer_id,
                            metric: None,
                            config_peer_type,
                            dgp_session_up: false,
                            filter_versions,
                            ingress_filter_tx,
                        }
                    )
                    .is_none()
            );

            assert!(
                dgp_instance_state
                    .peers
                    .entry(*peer_id)
                    .or_default()
                    .interfaces
                    .insert(ifindex)
            );

            ingress_filter_rx
        };

        if connect {
            self.start_connect(ifindex, peer_id, name, metric_oracle);
        } else {
            self.start_listen(ifindex, peer_id, name, metric_oracle);
        }

        let peer_interface_handle = PeerInterfaceHandle {
            dgp_instance: self,
            ifindex,
            itf,
            peer_id,
        };

        (ingress_filter_rx, peer_interface_handle)
    }

    pub fn drop_peer_interface(&self, ifindex: u32, itf: &str, peer_id: &NodeId) {
        debug!("dropping peer interface");

        let dgp_instance_state = &mut *self.dgp_instance_state_handle.lock().unwrap();

        assert!(
            dgp_instance_state
                .peer_interfaces
                .remove(&ifindex)
                .is_some()
        );

        assert!(
            dgp_instance_state
                .peers
                .get_mut(peer_id)
                .unwrap()
                .interfaces
                .remove(&ifindex)
        );

        dgp_instance_state.check_update_peer_lsa_params(peer_id);

        if let btree_map::Entry::Occupied(occupied) = dgp_instance_state.peers.entry(*peer_id) {
            if occupied.get().interfaces.is_empty() {
                occupied.remove();
            }
        } else {
            panic!()
        }

        dgp_instance_state
            .routes_installed
            .retain(|addr, itf_installed| {
                if *itf == *itf_installed.1 {
                    debug!(?addr, "deleting route due to peer interface being dropped");

                    let _ = itf::del_v6_route_direct(addr, itf);

                    false
                } else {
                    true
                }
            });
    }
}

impl<'a> PeerInterfaceHandle<'a> {
    pub fn update_metric(&self, metric: Option<u16>) -> Option<u16> {
        let mut dgp_instance_state = self.dgp_instance.dgp_instance_state_handle.lock().unwrap();

        let peer_interface = dgp_instance_state
            .peer_interfaces
            .get_mut(&self.ifindex)
            .unwrap();

        let prev_metric = peer_interface.metric;

        if prev_metric != metric {
            peer_interface.metric = metric;

            dgp_instance_state.check_update_peer_lsa_params(self.peer_id);
        }

        prev_metric
    }
}

impl<'a> Drop for PeerInterfaceHandle<'a> {
    fn drop(&mut self) {
        debug!("shutting down DGP for peer");

        self.dgp_instance.stop(self.ifindex);

        self.dgp_instance
            .drop_peer_interface(self.ifindex, self.itf, self.peer_id);
    }
}
