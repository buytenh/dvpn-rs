/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024 Lennert Buytenhek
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

use std::str;

use crate::{
    NODE_ID_LEN, NodeId, PeerType,
    lsa::{
        AttrKey, AttrSet, AttrValue, Lsa,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_LOCAL_ADDR, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER,
            ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
        },
        valid::{PEER_FLAGS_CUSTOMER, PEER_FLAGS_TRANSIT, PeerInfo, Valid},
    },
};

impl<T> Lsa<Valid<T>> {
    pub fn adv_path(&self) -> &[NodeId] {
        NodeId::slice_from_bytes(
            self.root
                .attr_set
                .get(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap()
                .data
                .value()
                .unwrap(),
        )
        .unwrap()
    }

    pub fn peers(&self) -> impl Iterator<Item = (&NodeId, PeerInfo)> {
        self.root.attr_set.iter().filter_map(|(k, v)| {
            if k.attr_type == ATTR_TYPE_PEER {
                let node_id_bytes: &[u8; NODE_ID_LEN] =
                    k.key.as_ref().unwrap()[..].try_into().unwrap();

                Some((node_id_bytes.into(), Self::to_peer_info(v)))
            } else {
                None
            }
        })
    }

    pub fn peer_info(&self, peer_id: &NodeId) -> Option<PeerInfo> {
        Some(Self::to_peer_info(self.root.attr_set.get(
            &AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]),
        )?))
    }

    fn to_peer_info(value: &AttrValue) -> PeerInfo {
        let set = value.data.set().unwrap();

        let metric = Self::peer_metric(set);

        let peer_flags = Self::peer_flags(set);
        let is_transit = (peer_flags & PEER_FLAGS_TRANSIT) != 0;
        let is_customer = (peer_flags & PEER_FLAGS_CUSTOMER) != 0;

        let peer_type = match (is_transit, is_customer) {
            (false, false) => PeerType::Epeer,
            (false, true) => PeerType::Customer,
            (true, false) => PeerType::Transit,
            (true, true) => PeerType::Ipeer,
        };

        PeerInfo { metric, peer_type }
    }

    fn peer_metric(val: &AttrSet) -> u16 {
        u16::from_be_bytes(
            val.attr_set
                .get(&AttrKey::new(PEER_ATTR_TYPE_METRIC))
                .unwrap()
                .data
                .value()
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    fn peer_flags(val: &AttrSet) -> u8 {
        val.attr_set
            .get(&AttrKey::new(PEER_ATTR_TYPE_FLAGS))
            .unwrap()
            .data
            .value()
            .unwrap()[0]
    }

    pub fn node_name(&self) -> Option<&str> {
        Some(
            str::from_utf8(
                self.root
                    .attr_set
                    .get(&AttrKey::new(ATTR_TYPE_NODE_NAME))?
                    .data
                    .value()
                    .unwrap(),
            )
            .unwrap(),
        )
    }

    pub fn version(&self) -> u64 {
        u64::from_be_bytes(
            self.root
                .attr_set
                .get(&AttrKey::new(ATTR_TYPE_VERSION))
                .unwrap()
                .data
                .value()
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    pub fn local_addr(&self) -> Option<&str> {
        Some(
            str::from_utf8(
                self.root
                    .attr_set
                    .get(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR))?
                    .data
                    .value()
                    .unwrap(),
            )
            .unwrap(),
        )
    }
}

#[cfg(test)]
mod test {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    use crate::{
        NodeId, PeerType,
        lsa::{
            AttrKey, AttrValue, Lsa, PeerInfo, Valid,
            valid::{Local, get::ATTR_TYPE_VERSION},
        },
        nodeid,
    };

    #[test]
    fn test() {
        let pkey = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap();

        let local_id = NodeId::from_pkey(&pkey).unwrap();

        let mut lsa = Lsa::<Valid<Local>>::new(pkey, Some("test_get"));

        lsa.add_local_addr("abcdef");

        let peer_id = nodeid!("000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g");

        lsa.add_peer(
            &peer_id,
            &PeerInfo {
                metric: 12345,
                peer_type: PeerType::Ipeer,
            },
        );

        let version = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        lsa.root.attr_set.insert(
            AttrKey::new(ATTR_TYPE_VERSION),
            AttrValue::new(true, &version[..]),
        );

        let lsa = lsa.sign_internal();

        assert_eq!(lsa.adv_path(), &[local_id]);

        assert_eq!(lsa.peers().collect::<Vec<_>>().len(), 1);

        for (peer_id2, peer_info) in lsa.peers() {
            assert_eq!(peer_id, *peer_id2);

            assert_eq!(
                peer_info,
                PeerInfo {
                    metric: 12345,
                    peer_type: PeerType::Ipeer
                }
            );
        }

        assert_eq!(
            lsa.peer_info(&peer_id).unwrap(),
            PeerInfo {
                metric: 12345,
                peer_type: PeerType::Ipeer
            }
        );

        assert_eq!(lsa.node_name().unwrap(), "test_get");

        assert_eq!(lsa.version(), u64::from_be_bytes(*version));

        assert_eq!(lsa.local_addr().unwrap(), "abcdef");
    }
}
