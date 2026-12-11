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
    iter,
};

use crate::{NodeId, PeerType, dijkstra, graph::Graph, lsa::LsaCollection};

// A typical VPN topology involves a single VPN concentrator that all VPN clients connect
// to.  In this scenario, the VPN concentrator is a single point of failure:
//
//           +--------------+
//           | concentrator |
//           +-+----------+-+
//             |          |
//     +-------+--+    +--+-------+
//     | client A |    | client B |
//     +----------+    +----------+
//
// In a larger set-up, there may be multiple VPN concentrators, and while these VPN
// concentrators will usually all peer with each other, each client will still only
// be connected to a single concentrator, which means that each concentrator is still
// a single point of failure:
//
//          +----------------+              +----------------+
//          | concentrator 1 +--------------+ concentrator 2 |
//          +--+----------+--+              +--+----------+--+
//             |          |                    |          |
//     +-------+--+    +--+-------+    +-------+--+    +--+-------+
//     | client A |    | client B |    | client C |    | client D |
//     +----------+    +----------+    +----------+    +----------+
//
// We would like to permit arbitrary topologies, including topologies where clients
// connect to multiple concentrators simultaneously, to eliminate the concentrators as
// single points of failure:
//
//          +----------------+  +----------------+
//          | concentrator 1 +--+ concentrator 2 |
//          +--+-----------+-+  +-+-----------+--+
//             |           |      |           |
//     +-------+--+      +-+------+-+      +--+-------+
//     | client A |      | client B |      | client C |
//     +----------+      +----------+      +----------+
//
// However, to be able to permit the most general of these cases, we would have to have
// the clients participate in the VPN's routing protocol, and with a standard
// metric-centered routing protocol such as OSPF, there is no way to prevent a situation
// where link failures can cause some of the inter-concentrator traffic to be routed
// through a client participating in the routing protocol, as in the diagram above, where
// a link failure between the concentrators can cause traffic between client A and client
// C to be routed through client B if B participates in the routing protocol.  This is
// something that we really don't want.
//
// dvpn solves this with a custom routing protocol, DGP (dvpn gateway protocol), which is
// a metric-centered routing protocol like OSPF, but with the additional feature, inspired
// by how BGP is deployed for inter-Autonomous-System routing on the internet, but baked
// directly into the routing protocol in the DGP case, that each node in the network
// indicates for each of its peers whether it is willing to transit traffic for this peer
// and whether it wants the peer to transit traffic for it.
//
// In the 'multiple concentrator' scenario, each client would then indicate that it
// expects the concentrators it connects to to transit traffic for it, but that it will
// not transit traffic for its concentrators.  In the diagram above, this would cause the
// path "concentrator 1 -> client B -> concentrator 2" to not be viable and to never be
// considered during routing calculations, thereby preventing the problem that we sought
// to prevent.
//
// Given how two bits are used to classify each of a node's peers (that is, whether or
// not the node is willing to transit for a given peer and whether or not it wants the
// peer to transit for it), we end up with four possible peer classifications:
//
//     +---+    +---+
//     | A +----+ B |
//     +---+    +---+
//
// B transits for A     A transits for B     B is to A
// no                   no                   external peer ("epeer")
// no                   yes                  customer
// yes                  no                   transit
// yes                  yes                  internal peer ("ipeer")
//
// This model mimics the way BGP is used to route internet traffic:
//
// - "customer" and "transit" reflect the situation where a smaller AS pays a larger AS
//   to deliver traffic between it and other ASes.
//
// - "ipeer" reflects the situation where two routers in the same AS speak iBGP with each
//   other, where A will treat all customers connected to B as its own customers (and
//   vice versa) and where any transits connected to A can be used as transits by B (and
//   vice versa).
//
// - "epeer" reflects the situation where two different ASes peer at an internet exchange
//   using eBGP, where A gains connectivity to B's iBGP peers and (paying) customers (and
//   vice versa), but where A does not gain access to B's transits or other eBGP peers
//   (or vice versa).
//
// For a scenario with three nodes:
//
//     +---+    +---+    +---+
//     | A +----+ B +----+ C |
//     +---+    +---+    +---+
//
// The following table shows whether B will forward traffic between A and C:
//
// A is to B \ C is to B    epeer   transit   customer   ipeer
//     epeer                no      no        yes        yes
//   transit                no      no        yes        yes
//  customer                yes     yes       yes        yes
//     ipeer                yes     yes       yes        yes
//
// In other words, a node B will forward traffic between its peers A and C if A is an
// ipeer or customer or if C is an ipeer or customer.  This matches the BGP model.
//
// Viewing this differently, a valid routed path A - B - C - D - E - ... can consist of
// the following peer types in succession:
// 1. any number of ipeer or transit peers
// 2. at most one epeer peer
// 3. any number of ipeer or customer peers
//
// Stated differently once again, once traffic from a node has been forwarded to an epeer
// or customer peer on its journey to its destination, it can not again be forwarded to a
// transit peer or to another epeer peer.
//
// It turns out that we can make the standard Dijkstra shortest path finding algorithm
// respect these transit constraints if we modify the underlying network graph a little
// bit.  We call this technique CSPF, and the code in this file implements this technique.
//
// To produce the corresponding CSPF graph for a given network graph, we do the following:
//
// - For each node A in the network graph, add nodes A_transit and A_nontransit to the
//   CSPF graph, along with a zero-cost directed edge from A_transit to A_nontransit.
//
// - For each directed edge (peer relationship) A -> B in the network graph, add the
//   following edges to the CSPF graph, depending on the type of peer relationship
//   between A and B, with each such CSPF edge having the same cost as the corresponding
//   edge in the network graph:
//
// B is to A        add edges
// transit          A_transit -> B_transit
// ipeer            A_transit -> B_transit, A_nontransit -> B_nontransit
// customer                                 A_nontransit -> B_nontransit
// epeer                                                                  A_transit -> B_nontransit
//
// In the CSPF graph thus constructed, if there is a path from A_transit to D_nontransit,
// then there is a valid path from A to D in the network graph that respects all transit
// restrictions.
//
// This can be illustrated as follows:
//
// - If, starting from A_transit, we have reached a node N_transit, we will have gotten
//   there by following only ipeer and transit edges, which means that we will have not
//   yet crossed a customer edge or an epeer edge, and as long as we continue to follow
//   only ipeer and transit edges, we stay in the *_transit plane.
//
// - If we follow an epeer or a customer edge at any point in our journey, we end up in
//   the *_nontransit plane, and from there, we can only follow other ipeer or customer
//   edges.  This enforces the following constraints:
//
//   - a customer edge can follow a transit edge ("I can reach a different customer of
//     one of my transits through that transit"), but a transit edge cannot follow a
//     customer edge ("I can't reach a different transit of one of my customers through
//     that customer"); and
//
//   - an epeer edge cannot follow another epeer edge ("I can't reach another epeer of
//     one of my epeers through that epeer").
//
// In the code below, NodePlane represents a node in the CSPF graph, with
// NodePlane::new(A, false) corresponding to A_transit, and NodePlane::new(A, true)
// corresponding to A_nontransit.
impl<'a, T: LsaCollection> Graph for &'a T {
    type Vertex = NodePlane<'a>;

    fn edges(&self, from: &NodePlane<'a>) -> impl Iterator<Item = (NodePlane<'a>, u16)> {
        iter::from_coroutine(
            #[coroutine]
            || {
                if let Some(from_lsa) = self.best_lsa(from.node) {
                    if !from.transit_forgone {
                        // F_transit -> F_nontransit
                        yield (NodePlane::new(from.node, true), 0);
                    }

                    for (to_id, forward) in from_lsa.peers() {
                        if let Some(to_lsa) = self.best_lsa(to_id)
                            && let Some(reverse) = to_lsa.peer_info(from.node)
                        {
                            let agreed = forward.peer_type.agree_reverse(reverse.peer_type);

                            // F_transit -> T_transit [-> T_nontransit] iff transit or ipeer
                            if !from.transit_forgone && agreed.is_transit() {
                                yield (NodePlane::new(to_id, false), forward.metric);
                            }

                            // F_transit -> T_nontransit iff epeer
                            if !from.transit_forgone && agreed == PeerType::Epeer {
                                yield (NodePlane::new(to_id, true), forward.metric);
                            }

                            // [F_transit ->] F_nontransit -> T_nontransit iff ipeer or customer
                            if from.transit_forgone && agreed.is_customer() {
                                yield (NodePlane::new(to_id, true), forward.metric);
                            }
                        }
                    }
                }
            },
        )
    }
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodePlane<'a> {
    pub node: &'a NodeId,
    pub transit_forgone: bool,
}

impl<'a> NodePlane<'a> {
    pub fn new(node_id: &'a NodeId, transit_forgone: bool) -> NodePlane<'a> {
        NodePlane {
            node: node_id,
            transit_forgone,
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
        });

        LsaCspfTree {
            node_successors,
            nexthop,
        }
    }

    fn cspf(&self, root_id: &NodeId, mut cspf_tree_edge_found: impl FnMut(NodeId, NodeId, u32)) {
        let mut visited = HashSet::new();

        dijkstra(
            self,
            &NodePlane::new(root_id, false),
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
                if visited.insert(*to_id.node) {
                    cspf_tree_edge_found(*from_id.node, *to_id.node, cost);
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

    pub fn print_nexthops(&self, lsa_collection: &impl LsaCollection) {
        for (node, nexthop) in &self.nexthop {
            println!(
                "{} via {}",
                lsa_collection.lsa_name_or_base32hex(node),
                lsa_collection.lsa_name_or_base32hex(nexthop)
            );
        }
    }

    pub fn print_successors(&self, lsa_collection: &impl LsaCollection, root_id: &NodeId) {
        self.print_successors_rec(lsa_collection, root_id, 0, 0);
        println!();
    }

    fn print_successors_rec(
        &self,
        lsa_collection: &impl LsaCollection,
        node_id: &NodeId,
        cost: u32,
        level: usize,
    ) {
        for _ in 0..level {
            print!("    ");
        }
        println!(
            "{} (cost {})",
            lsa_collection.lsa_name_or_base32hex(node_id),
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
