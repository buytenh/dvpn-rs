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

use std::{
    collections::{BTreeMap, HashSet},
    ops::ControlFlow,
};

use crate::{NodeId, lsa::LsaCollection, spf, spf::Graph};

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

pub trait CspfCollection: LsaCollection + Sized {
    fn cspf_tree(&self, root_id: &NodeId) -> LsaCspfTree {
        let mut node_successors = BTreeMap::new();
        let mut nexthop = BTreeMap::new();

        self.cspf(root_id, |from_id, to_id, cost| {
            node_successors
                .entry(from_id)
                .or_insert_with(BTreeMap::new)
                .insert(to_id, cost);

            if from_id == *root_id && to_id != *root_id {
                nexthop.insert(to_id, to_id);
            } else if from_id != *root_id {
                nexthop.insert(to_id, *nexthop.get(&from_id).unwrap());
            }

            ControlFlow::Continue(())
        });

        LsaCspfTree {
            node_successors,
            nexthop,
        }
    }

    fn cspf<F>(&self, root_id: &NodeId, mut cspf_tree_edge_found: F)
    where
        F: FnMut(NodeId, NodeId, u32) -> ControlFlow<(), ()>,
    {
        let mut visited = HashSet::new();

        spf(
            &self,
            &NodePlane::new(root_id, true),
            |from_id, to_id, cost| {
                //
                // If we are visiting a node ("to") that is in the transit plane, we know that its
                // predecessor ("from") will be its true predecessor (also being in the transit plane).
                //
                // If we are visiting a node that's not in the transit plane, its predecessor is either:
                // - also not in the transit plane, in which case it is its true predecessor;
                // - in the transit plane, in which case it is itself, and not its true predecessor.
                //
                // We want to record only the true predecessor of each node, and we do this by only
                // inserting a node if we visit it for the first time.
                //
                match visited.insert(*to_id.node) {
                    true => cspf_tree_edge_found(*from_id.node, *to_id.node, cost),
                    false => ControlFlow::Continue(()),
                }
            },
        );
    }
}

impl<T: LsaCollection> CspfCollection for T {}

pub struct LsaCspfTree {
    pub node_successors: BTreeMap<NodeId, BTreeMap<NodeId, u32>>,
    pub nexthop: BTreeMap<NodeId, NodeId>,
}

impl LsaCspfTree {
    pub fn is_edge_on_spf_tree(&self, from_id: &NodeId, to_id: &NodeId) -> bool {
        if let Some(successors) = self.node_successors.get(from_id)
            && successors.contains_key(to_id)
        {
            true
        } else if let Some(successors) = self.node_successors.get(to_id)
            && successors.contains_key(from_id)
        {
            true
        } else {
            false
        }
    }

    pub fn print_nexthops<T>(&self, lsa_collection: &T)
    where
        T: LsaCollection,
    {
        for (node, nexthop) in &self.nexthop {
            println!(
                "{} via {}",
                lsa_collection.lsa_name_base32hex(node),
                lsa_collection.lsa_name_base32hex(nexthop)
            );
        }
    }

    pub fn print_successors<T>(&self, lsa_collection: &T, root_id: &NodeId)
    where
        T: LsaCollection,
    {
        self.print_successors_rec(lsa_collection, root_id, 0, 0);
        println!();
    }

    fn print_successors_rec<T>(&self, lsa_collection: &T, node_id: &NodeId, cost: u32, level: usize)
    where
        T: LsaCollection,
    {
        for _ in 0..level {
            print!("    ");
        }
        println!(
            "{} (cost {})",
            lsa_collection.lsa_name_base32hex(node_id),
            cost
        );

        if let Some(successors) = self.node_successors.get(node_id) {
            for (successor, cost) in successors {
                if *node_id != *successor {
                    self.print_successors_rec(lsa_collection, successor, *cost, level + 1);
                }
            }
        }
    }
}
