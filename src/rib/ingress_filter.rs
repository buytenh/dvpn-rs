/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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
    collections::HashMap,
    fmt::{Display, Error, Formatter},
    net::Ipv6Addr,
};

use crate::{ConfigPeerType, NodeId, find_reachable_nodes, lsa::LsaCollection, rib::NodePlane};

// Build a packet ingress filter for the following scenario:
//
//     A ~~~ B --- C ~~~ D
//
// where
//
//     A = packet source
//     B = peer that the filtering node receives the packet from
//     C = filtering node (typically the local node)
//     D = packet destination
//
// Note that it is possible that A == B and/or C == D.
#[derive(Debug)]
pub struct IngressFilter {
    pub src_addrs: HashMap<Ipv6Addr, NodeRelationship>,
    pub dst_addrs: HashMap<Ipv6Addr, NodeRelationship>,
    pub link_local_src: Ipv6Addr,
    pub link_local_dst: Ipv6Addr,
}

#[derive(Debug, Eq, PartialEq)]
pub enum NodeRelationship {
    TransitEpeer,
    IpeerCustomer,
}

impl IngressFilter {
    pub fn new(
        lsa_collection: &impl LsaCollection,
        filtering_node_id: &NodeId,
        peer_id: &NodeId,
        config_peer_type: ConfigPeerType,
    ) -> Self {
        let mut src_addrs = HashMap::new();
        let mut dst_addrs = HashMap::new();

        if let Some(peer_type) = config_peer_type.peer_type() {
            // To determine what source addresses can be present in packets sent by B to C,
            // figure out which nodes can reach C via B, which we do by figuring out which
            // nodes we can reach from B in the sub-graph in which C is deleted.  This works
            // because CSPF routing paths are symmetrical -- that is, if there is a valid
            // path from A to B, then the reverse path is a valid path from B to A.
            //
            // In addition to determining which nodes are reachable, we also want to
            // determine which of those nodes are (transitively) Ipeers or Customers of ours,
            // and which of those nodes are (merely) Transits or Epeers.  We need to do this
            // because if we are forwarding a packet with source address A and destination
            // address D, we have to make sure that A and D aren't both Transits/Epeers to us
            // -- that is, either A or D (or both) needs to be a Ipeer/Customer of ours for
            // the forwarding to be permitted.

            // If this peer is an Ipeer or Customer, then all of its Ipeer and Customer peers
            // (as well as _their_ Ipeer and Customer peers) are to be (transitively) considered
            // Ipeers/Customers of ours for the purpose of the ingress check.
            //
            // We recursively enumerate all of our peer's Ipeer and Customer peers by
            // transitively labeling all nodes that can be reached through Ipeer and Customer
            // edges, where for each Ipeer/Customer edge A -> B in the network graph, there
            // will be an edge A_nontransit -> B_nontransit in the CSPF graph.
            if peer_type.is_customer() {
                find_reachable_nodes(
                    lsa_collection,
                    &[NodePlane::new(filtering_node_id, true)],
                    &NodePlane::new(peer_id, true),
                    |nodeplane| {
                        assert!(
                            src_addrs
                                .insert(nodeplane.node.to_orchid(), NodeRelationship::IpeerCustomer)
                                .is_none()
                        );
                    },
                );
            }

            // If this peer is an Ipeer or Transit, all nodes we can reach from this peer by
            // traversing at most one Customer or Epeer edge and that have not already been
            // marked as NodeRelationship::IpeerCustomer in the previous step are to be
            // (transitively) considered Transits/Epeers of ours.
            if peer_type.is_transit() {
                find_reachable_nodes(
                    lsa_collection,
                    &[
                        NodePlane::new(filtering_node_id, false),
                        NodePlane::new(filtering_node_id, true),
                    ],
                    &NodePlane::new(peer_id, false),
                    |nodeplane| {
                        src_addrs
                            .entry(nodeplane.node.to_orchid())
                            .or_insert(NodeRelationship::TransitEpeer);
                    },
                );
            }

            // If this peer is an Epeer, all nodes that can be reached through Ipeer and
            // Customer edges (A_nontransit -> B_nontransit in the CSPF graph) are to be
            // (transitively) considered Transits/Epeers of ours.  (Note that we do not
            // consider Transits and Epeers of our Epeers to be reachable nodes, as per the
            // CSPF routing rules.)
            if !peer_type.is_customer() && !peer_type.is_transit() {
                find_reachable_nodes(
                    lsa_collection,
                    &[NodePlane::new(filtering_node_id, true)],
                    &NodePlane::new(peer_id, true),
                    |nodeplane| {
                        assert!(
                            src_addrs
                                .insert(nodeplane.node.to_orchid(), NodeRelationship::TransitEpeer)
                                .is_none()
                        );
                    },
                );
            }

            // To determine what destination addresses can be present in packets sent by B to
            // C, figure out which nodes can be reached from C in the sub-graph in which B is
            // deleted.
            //
            // In addition, determine which of those destinations are Ipeers or Customers of
            // C, and which are Transits or Epeers, just as we do for src_addrs above.

            // Recursively enumerate all Ipeers/Customers of C by traversing all Ipeer and
            // Customer edges, by considering all A_nontransit -> B_nontransit edges in the
            // CSPF graph.
            find_reachable_nodes(
                lsa_collection,
                &[NodePlane::new(peer_id, true)],
                &NodePlane::new(filtering_node_id, true),
                |nodeplane| {
                    assert!(
                        dst_addrs
                            .insert(nodeplane.node.to_orchid(), NodeRelationship::IpeerCustomer)
                            .is_none()
                    );
                },
            );

            // Recursively enumerate all other reachable nodes by traversing at most one
            // Customer or Epeer edge, and mark all nodes so reachable but not yet previously
            // marked as ::TransitEpeer nodes.
            find_reachable_nodes(
                lsa_collection,
                &[
                    NodePlane::new(peer_id, false),
                    NodePlane::new(peer_id, true),
                ],
                &NodePlane::new(filtering_node_id, false),
                |nodeplane| {
                    dst_addrs
                        .entry(nodeplane.node.to_orchid())
                        .or_insert(NodeRelationship::TransitEpeer);
                },
            );
        }

        IngressFilter {
            src_addrs,
            dst_addrs,
            link_local_src: peer_id.to_link_local(),
            link_local_dst: filtering_node_id.to_link_local(),
        }
    }

    pub fn ingress_check(&self, src: &Ipv6Addr, dst: &Ipv6Addr) -> bool {
        if Self::is_orchid(src) && Self::is_orchid(dst) {
            // Permit the packet if either the source or the destination (or both) is an
            // Ipeer or Customer of ours.  (In other words, reject the packet if both the
            // source and the destination are Transits or Epeers to us.)
            if let Some(src_host_type) = self.src_addrs.get(src)
                && let Some(dst_host_type) = self.dst_addrs.get(dst)
                && (*src_host_type == NodeRelationship::IpeerCustomer
                    || *dst_host_type == NodeRelationship::IpeerCustomer)
            {
                true
            } else {
                false
            }
        } else {
            *src == self.link_local_src && *dst == self.link_local_dst
        }
    }

    fn is_orchid(addr: &Ipv6Addr) -> bool {
        let seg = addr.segments();

        seg[0] == 0x2001 && seg[1] == 0x2f
    }
}

pub struct IngressFilterDisplay<'a, T> {
    lsa_collection: &'a T,
    ingress_filter: &'a IngressFilter,
}

impl IngressFilter {
    pub fn display<'a, T>(&'a self, lsa_collection: &'a T) -> IngressFilterDisplay<'a, T>
    where
        T: LsaCollection,
    {
        IngressFilterDisplay {
            lsa_collection,
            ingress_filter: self,
        }
    }
}

impl<'a, T: LsaCollection> Display for IngressFilterDisplay<'a, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        let addr_to_name = self
            .lsa_collection
            .iter()
            .map(|(node_id, lsa)| (node_id.to_orchid(), lsa.name_or_base32hex()))
            .collect::<HashMap<Ipv6Addr, String>>();

        writeln!(f, "    source addresses")?;

        for (src_addr, node_relationship) in &self.ingress_filter.src_addrs {
            writeln!(
                f,
                "        {:20} {:?}",
                addr_to_name
                    .get(src_addr)
                    .map(|name| name.to_owned())
                    .unwrap_or_else(|| format!("{}", src_addr)),
                node_relationship
            )?;
        }

        writeln!(f, "    destination addresses")?;

        for (dst_addr, node_relationship) in &self.ingress_filter.dst_addrs {
            writeln!(
                f,
                "        {:20} {:?}",
                addr_to_name
                    .get(dst_addr)
                    .map(|name| name.to_owned())
                    .unwrap_or_else(|| format!("{}", dst_addr)),
                node_relationship
            )?;
        }

        writeln!(
            f,
            "    link_local_src: {}",
            self.ingress_filter.link_local_src
        )?;

        write!(
            f,
            "    link_local_dst: {}",
            self.ingress_filter.link_local_dst
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    use crate::{
        NodeId, PeerType as PT,
        lsa::{Lsa, PeerInfo, Valid, valid::Local},
        rib::{LsaSet, ingress_filter::IngressFilter},
    };

    // Verify whether B should accept packets from A that have A as source
    // address and C as destination address.
    //
    //     A --- B --- C
    //
    // a_is_to_b, c_is_to_b, ingress_check_result
    const TEST_CASES3: [(PT, PT, bool); 16] = [
        (PT::Epeer, PT::Epeer, false),
        (PT::Epeer, PT::Customer, true),
        (PT::Epeer, PT::Transit, false),
        (PT::Epeer, PT::Ipeer, true),
        (PT::Customer, PT::Epeer, true),
        (PT::Customer, PT::Customer, true),
        (PT::Customer, PT::Transit, true),
        (PT::Customer, PT::Ipeer, true),
        (PT::Transit, PT::Epeer, false),
        (PT::Transit, PT::Customer, true),
        (PT::Transit, PT::Transit, false),
        (PT::Transit, PT::Ipeer, true),
        (PT::Ipeer, PT::Epeer, true),
        (PT::Ipeer, PT::Customer, true),
        (PT::Ipeer, PT::Transit, true),
        (PT::Ipeer, PT::Ipeer, true),
    ];

    #[test]
    fn test3() {
        let mut keys = Vec::new();

        for _ in 0..3 {
            keys.push(
                PKey::from_ec_key(
                    EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
                )
                .unwrap(),
            );
        }

        keys.sort_by_cached_key(|pkey| NodeId::from_pkey(pkey).unwrap());

        let a_id = NodeId::from_pkey(&keys[0]).unwrap();
        let b_id = NodeId::from_pkey(&keys[1]).unwrap();
        let c_id = NodeId::from_pkey(&keys[2]).unwrap();

        if false {
            println!("a {}", a_id);
            println!("b {}", b_id);
            println!("c {}", c_id);
            println!();
        }

        for (a_is_to_b, c_is_to_b, ingress_check_result) in &TEST_CASES3 {
            let mut a = Lsa::<Valid<Local>>::new(keys[0].clone(), Some("a"));
            let mut b = Lsa::<Valid<Local>>::new(keys[1].clone(), Some("b"));
            let mut c = Lsa::<Valid<Local>>::new(keys[2].clone(), Some("c"));

            let mut lsa_set = LsaSet::new();

            fn peer_info(peer_type: PT) -> PeerInfo {
                PeerInfo {
                    metric: 1,
                    peer_type,
                }
            }

            a.add_peer(&b_id, &peer_info(a_is_to_b.reverse()));
            b.add_peer(&a_id, &peer_info(*a_is_to_b));

            b.add_peer(&c_id, &peer_info(*c_is_to_b));
            c.add_peer(&b_id, &peer_info(c_is_to_b.reverse()));

            lsa_set.lsas.insert(a_id, Arc::new(a));
            lsa_set.lsas.insert(b_id, Arc::new(b));
            lsa_set.lsas.insert(c_id, Arc::new(c));

            let ingress_filter =
                IngressFilter::new(&lsa_set, &b_id, &a_id, a_is_to_b.to_config_peer_type());

            if false {
                println!(
                    "{:8} {:8} {:5} {:5}",
                    format!("{:?}", a_is_to_b),
                    format!("{:?}", c_is_to_b),
                    ingress_filter.ingress_check(&a_id.to_orchid(), &c_id.to_orchid()),
                    *ingress_check_result
                );
            }

            assert_eq!(
                ingress_filter.ingress_check(&a_id.to_orchid(), &c_id.to_orchid()),
                *ingress_check_result
            );
        }
    }

    // Verify whether C should accept packets from B that have A as source
    // address and D as destination address.
    //
    //     A --- B --- C --- D
    //
    // a_is_to_b, b_is_to_c, d_is_to_c, ingress_check_result
    const TEST_CASES4: [(PT, PT, PT, bool); 64] = [
        (PT::Epeer, PT::Epeer, PT::Epeer, false),
        (PT::Epeer, PT::Epeer, PT::Customer, false),
        (PT::Epeer, PT::Epeer, PT::Transit, false),
        (PT::Epeer, PT::Epeer, PT::Ipeer, false),
        (PT::Epeer, PT::Customer, PT::Epeer, false),
        (PT::Epeer, PT::Customer, PT::Customer, false),
        (PT::Epeer, PT::Customer, PT::Transit, false),
        (PT::Epeer, PT::Customer, PT::Ipeer, false),
        (PT::Epeer, PT::Transit, PT::Epeer, false),
        (PT::Epeer, PT::Transit, PT::Customer, true),
        (PT::Epeer, PT::Transit, PT::Transit, false),
        (PT::Epeer, PT::Transit, PT::Ipeer, true),
        (PT::Epeer, PT::Ipeer, PT::Epeer, false),
        (PT::Epeer, PT::Ipeer, PT::Customer, true),
        (PT::Epeer, PT::Ipeer, PT::Transit, false),
        (PT::Epeer, PT::Ipeer, PT::Ipeer, true),
        (PT::Customer, PT::Epeer, PT::Epeer, false),
        (PT::Customer, PT::Epeer, PT::Customer, true),
        (PT::Customer, PT::Epeer, PT::Transit, false),
        (PT::Customer, PT::Epeer, PT::Ipeer, true),
        (PT::Customer, PT::Customer, PT::Epeer, true),
        (PT::Customer, PT::Customer, PT::Customer, true),
        (PT::Customer, PT::Customer, PT::Transit, true),
        (PT::Customer, PT::Customer, PT::Ipeer, true),
        (PT::Customer, PT::Transit, PT::Epeer, false),
        (PT::Customer, PT::Transit, PT::Customer, true),
        (PT::Customer, PT::Transit, PT::Transit, false),
        (PT::Customer, PT::Transit, PT::Ipeer, true),
        (PT::Customer, PT::Ipeer, PT::Epeer, true),
        (PT::Customer, PT::Ipeer, PT::Customer, true),
        (PT::Customer, PT::Ipeer, PT::Transit, true),
        (PT::Customer, PT::Ipeer, PT::Ipeer, true),
        (PT::Transit, PT::Epeer, PT::Epeer, false),
        (PT::Transit, PT::Epeer, PT::Customer, false),
        (PT::Transit, PT::Epeer, PT::Transit, false),
        (PT::Transit, PT::Epeer, PT::Ipeer, false),
        (PT::Transit, PT::Customer, PT::Epeer, false),
        (PT::Transit, PT::Customer, PT::Customer, false),
        (PT::Transit, PT::Customer, PT::Transit, false),
        (PT::Transit, PT::Customer, PT::Ipeer, false),
        (PT::Transit, PT::Transit, PT::Epeer, false),
        (PT::Transit, PT::Transit, PT::Customer, true),
        (PT::Transit, PT::Transit, PT::Transit, false),
        (PT::Transit, PT::Transit, PT::Ipeer, true),
        (PT::Transit, PT::Ipeer, PT::Epeer, false),
        (PT::Transit, PT::Ipeer, PT::Customer, true),
        (PT::Transit, PT::Ipeer, PT::Transit, false),
        (PT::Transit, PT::Ipeer, PT::Ipeer, true),
        (PT::Ipeer, PT::Epeer, PT::Epeer, false),
        (PT::Ipeer, PT::Epeer, PT::Customer, true),
        (PT::Ipeer, PT::Epeer, PT::Transit, false),
        (PT::Ipeer, PT::Epeer, PT::Ipeer, true),
        (PT::Ipeer, PT::Customer, PT::Epeer, true),
        (PT::Ipeer, PT::Customer, PT::Customer, true),
        (PT::Ipeer, PT::Customer, PT::Transit, true),
        (PT::Ipeer, PT::Customer, PT::Ipeer, true),
        (PT::Ipeer, PT::Transit, PT::Epeer, false),
        (PT::Ipeer, PT::Transit, PT::Customer, true),
        (PT::Ipeer, PT::Transit, PT::Transit, false),
        (PT::Ipeer, PT::Transit, PT::Ipeer, true),
        (PT::Ipeer, PT::Ipeer, PT::Epeer, true),
        (PT::Ipeer, PT::Ipeer, PT::Customer, true),
        (PT::Ipeer, PT::Ipeer, PT::Transit, true),
        (PT::Ipeer, PT::Ipeer, PT::Ipeer, true),
    ];

    #[test]
    fn test4() {
        let mut keys = Vec::new();

        for _ in 0..4 {
            keys.push(
                PKey::from_ec_key(
                    EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
                )
                .unwrap(),
            );
        }

        keys.sort_by_cached_key(|pkey| NodeId::from_pkey(pkey).unwrap());

        let a_id = NodeId::from_pkey(&keys[0]).unwrap();
        let b_id = NodeId::from_pkey(&keys[1]).unwrap();
        let c_id = NodeId::from_pkey(&keys[2]).unwrap();
        let d_id = NodeId::from_pkey(&keys[3]).unwrap();

        if false {
            println!("a {}", a_id);
            println!("b {}", b_id);
            println!("c {}", c_id);
            println!("d {}", d_id);
            println!();
        }

        for (a_is_to_b, b_is_to_c, d_is_to_c, ingress_check_result) in &TEST_CASES4 {
            let mut a = Lsa::<Valid<Local>>::new(keys[0].clone(), Some("a"));
            let mut b = Lsa::<Valid<Local>>::new(keys[1].clone(), Some("b"));
            let mut c = Lsa::<Valid<Local>>::new(keys[2].clone(), Some("c"));
            let mut d = Lsa::<Valid<Local>>::new(keys[3].clone(), Some("d"));

            let mut lsa_set = LsaSet::new();

            fn peer_info(peer_type: PT) -> PeerInfo {
                PeerInfo {
                    metric: 1,
                    peer_type,
                }
            }

            a.add_peer(&b_id, &peer_info(a_is_to_b.reverse()));
            b.add_peer(&a_id, &peer_info(*a_is_to_b));

            b.add_peer(&c_id, &peer_info(b_is_to_c.reverse()));
            c.add_peer(&b_id, &peer_info(*b_is_to_c));

            c.add_peer(&d_id, &peer_info(*d_is_to_c));
            d.add_peer(&c_id, &peer_info(d_is_to_c.reverse()));

            lsa_set.lsas.insert(a_id, Arc::new(a));
            lsa_set.lsas.insert(b_id, Arc::new(b));
            lsa_set.lsas.insert(c_id, Arc::new(c));
            lsa_set.lsas.insert(d_id, Arc::new(d));

            let ingress_filter =
                IngressFilter::new(&lsa_set, &c_id, &b_id, b_is_to_c.to_config_peer_type());

            if false {
                println!(
                    "{:8} {:8} {:8} {:5} {:5}",
                    format!("{:?}", a_is_to_b),
                    format!("{:?}", b_is_to_c),
                    format!("{:?}", d_is_to_c),
                    ingress_filter.ingress_check(&a_id.to_orchid(), &d_id.to_orchid()),
                    *ingress_check_result
                );
            }

            assert_eq!(
                ingress_filter.ingress_check(&a_id.to_orchid(), &d_id.to_orchid()),
                *ingress_check_result
            );
        }
    }
}
