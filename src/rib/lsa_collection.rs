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

use std::sync::Arc;

use crate::{
    NodeId,
    lsa::{Lsa, Valid},
    spf::Graph,
};

pub trait LsaCollection {
    type T;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<Self::T>>>>;

    fn lsa_name(&self, node_id: &NodeId) -> String {
        if let Some(lsa) = self.best_lsa(node_id)
            && let Some(node_name) = lsa.node_name()
        {
            node_name.to_owned()
        } else {
            format!("{}", node_id)
        }
    }

    fn lsa_name_base32(&self, node_id: &NodeId) -> String {
        if let Some(lsa) = self.best_lsa(node_id)
            && let Some(node_name) = lsa.node_name()
        {
            node_name.to_owned()
        } else {
            format!("{:#}", node_id)
        }
    }
}

impl<'a, T: LsaCollection> Graph for &'a T {
    type Vertex = NodePlane<'a>;

    fn edges(&self, from: &NodePlane<'a>) -> impl Iterator<Item = (NodePlane<'a>, u16)> {
        // TODO: don't build Vec here
        let mut edges = Vec::<(NodePlane<'a>, u16)>::new();

        if from.transit_plane {
            edges.push((
                NodePlane {
                    node: from.node,
                    transit_plane: false,
                },
                0,
            ));
        }

        if let Some(from_lsa) = self.best_lsa(from.node) {
            for (to_id, forward) in from_lsa.peers() {
                if let Some(to_lsa) = self.best_lsa(to_id)
                    && let Some(reverse) = to_lsa.peer_info(from.node)
                {
                    let forward_transit = forward.is_transit && reverse.is_customer;
                    let forward_customer = forward.is_customer && reverse.is_transit;

                    let mut to_transit_plane = None;

                    if from.transit_plane {
                        if forward_transit {
                            to_transit_plane = Some(true)
                        } else if !forward_customer {
                            to_transit_plane = Some(false)
                        }
                    } else if forward_customer {
                        to_transit_plane = Some(false)
                    }

                    if let Some(to_transit_plane) = to_transit_plane {
                        edges.push((
                            NodePlane {
                                node: to_id,
                                transit_plane: to_transit_plane,
                            },
                            forward.metric,
                        ));
                    }
                }
            }
        }

        edges.into_iter()
    }
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodePlane<'a> {
    pub node: &'a NodeId,
    pub transit_plane: bool,
}

impl<'a> NodePlane<'a> {
    pub fn new(node_id: &'a NodeId, transit_plane: bool) -> NodePlane<'a> {
        NodePlane {
            node: node_id,
            transit_plane,
        }
    }
}
