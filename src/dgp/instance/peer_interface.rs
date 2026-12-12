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

use std::{collections::btree_map, sync::Arc};

use smallvec::SmallVec;
use tokio::sync::watch;
use tracing::debug;

use crate::{
    NodeId, PeerType,
    dgp::instance::{DgpInstance, PeerInterface},
    itf,
    rib::IngressFilter,
};

pub struct PeerInterfaceHandle<'a> {
    dgp_instance: &'a DgpInstance,
    ifindex: u32,
    itf: &'a str,
    peer_id: &'a NodeId,
    name: &'a Arc<str>,
}

impl DgpInstance {
    pub async fn new_peer_interface<'a>(
        &'a self,
        ifindex: u32,
        itf: &'a str,
        peer_id: &'a NodeId,
        name: &'a Arc<str>,
        connect: bool,
        peer_type: PeerType,
    ) -> (watch::Receiver<Arc<IngressFilter>>, PeerInterfaceHandle<'a>) {
        debug!(
            local_id = ?self.local_id,
            ifindex,
            itf,
            ?peer_id,
            %name,
            connect,
            ?peer_type,
            "registering new peer interface",
        );

        let ingress_filter_rx = {
            let dgp_instance_state = &mut *self.dgp_instance_state_handle.lock().unwrap();

            let mut filter_versions = SmallVec::new();

            let ingress_filter = Arc::new(IngressFilter::new(
                &dgp_instance_state.loc_rib,
                &self.local_id,
                peer_id,
                peer_type,
            ));

            filter_versions.push(ingress_filter.clone());

            let (ingress_filter_tx, ingress_filter_rx) = watch::channel(ingress_filter);

            let peer_interface = PeerInterface {
                itf: itf.into(),
                peer_id: *peer_id,
                metric: None,
                peer_type,
                filter_versions,
                ingress_filter_tx,
            };

            assert!(
                dgp_instance_state
                    .peer_interfaces
                    .insert(ifindex, peer_interface)
                    .is_none()
            );

            let peer = dgp_instance_state.peers.entry(*peer_id).or_default();

            peer.interfaces.insert(ifindex);

            self.check_update_peer_lsa_params(
                peer_id,
                &mut dgp_instance_state.local_lsa,
                &dgp_instance_state.peer_interfaces,
                peer,
            );

            ingress_filter_rx
        };

        if connect {
            self.start_connect(ifindex, peer_id, name);
        } else {
            self.start_listen(ifindex, peer_id, name);
        }

        let peer_interface_handle = PeerInterfaceHandle {
            dgp_instance: self,
            ifindex,
            itf,
            peer_id,
            name,
        };

        (ingress_filter_rx, peer_interface_handle)
    }

    pub fn drop_peer_interface(&self, ifindex: u32, itf: &str, peer_id: &NodeId, name: &str) {
        debug!(local_id = ?self.local_id, ifindex, itf, ?peer_id, name, "dropping peer interface");

        let dgp_instance_state = &mut *self.dgp_instance_state_handle.lock().unwrap();

        assert!(
            dgp_instance_state
                .peer_interfaces
                .remove(&ifindex)
                .is_some()
        );

        let btree_map::Entry::Occupied(mut occupied) = dgp_instance_state.peers.entry(*peer_id)
        else {
            panic!()
        };

        let peer = occupied.get_mut();

        assert!(peer.interfaces.remove(&ifindex));

        self.check_update_peer_lsa_params(
            peer_id,
            &mut dgp_instance_state.local_lsa,
            &dgp_instance_state.peer_interfaces,
            peer,
        );

        if peer.interfaces.is_empty() {
            occupied.remove();
        }

        dgp_instance_state
            .routes_installed
            .retain(|addr, itf_installed| {
                if *itf == **itf_installed {
                    debug!(
                        local_id = ?self.local_id,
                        ?addr,
                        ifindex,
                        itf,
                        ?peer_id,
                        name,
                        "deleting route due to peer interface being dropped"
                    );

                    let _ = itf::del_v6_route_direct(addr, itf);

                    false
                } else {
                    true
                }
            });
    }
}

impl PeerInterface {
    pub fn itf(&self) -> &str {
        &self.itf
    }
}

impl<'a> PeerInterfaceHandle<'a> {
    pub fn name(&self) -> &Arc<str> {
        self.name
    }

    pub fn update_metric(&self, metric: Option<u16>) -> Option<u16> {
        let dgp_instance_state = &mut *self.dgp_instance.dgp_instance_state_handle.lock().unwrap();

        let peer_interface = dgp_instance_state
            .peer_interfaces
            .get_mut(&self.ifindex)
            .unwrap();

        let prev_metric = peer_interface.metric;

        if prev_metric != metric {
            peer_interface.metric = metric;

            let peer_id = peer_interface.peer_id;

            self.dgp_instance.check_update_peer_lsa_params(
                &peer_id,
                &mut dgp_instance_state.local_lsa,
                &dgp_instance_state.peer_interfaces,
                dgp_instance_state.peers.get_mut(&peer_id).unwrap(),
            );
        }

        prev_metric
    }
}

impl<'a> Drop for PeerInterfaceHandle<'a> {
    fn drop(&mut self) {
        debug!(
            peer_id = ?self.peer_id,
            itf = self.itf,
            "shutting down DGP for peer"
        );

        self.dgp_instance.stop(self.ifindex);

        self.dgp_instance
            .drop_peer_interface(self.ifindex, self.itf, self.peer_id, self.name);
    }
}
