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
    NODE_ID_LEN, NodeId,
    lsa::{
        AttrKey, AttrSet, AttrValue, Lsa,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_VERSION,
            PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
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

    pub fn adv_path_len(&self) -> usize {
        self.root
            .attr_set
            .get(&AttrKey::new(ATTR_TYPE_ADV_PATH))
            .unwrap()
            .data
            .value()
            .unwrap()
            .len()
            / NODE_ID_LEN
    }

    pub fn adv_path_element(&self, index: usize) -> &NodeId {
        let val = &self
            .root
            .attr_set
            .get(&AttrKey::new(ATTR_TYPE_ADV_PATH))
            .unwrap()
            .data
            .value()
            .unwrap();

        let offset = index * NODE_ID_LEN;

        let node_id_bytes: &[u8; NODE_ID_LEN] = val[offset..][..NODE_ID_LEN].try_into().unwrap();

        node_id_bytes.into()
    }

    pub fn adv_path_contains(&self, node_id: &NodeId) -> bool {
        for i in 0..self.adv_path_len() {
            if self.adv_path_element(i) == node_id {
                return true;
            }
        }

        false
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
            &AttrKey::new_with_key(ATTR_TYPE_PEER, peer_id.id()[..].to_owned()),
        )?))
    }

    fn to_peer_info(value: &AttrValue) -> PeerInfo {
        let set = value.data.set().unwrap();

        let metric = Self::peer_metric(set);

        let peer_flags = Self::peer_flags(set);
        let is_customer = (peer_flags & PEER_FLAGS_CUSTOMER) != 0;
        let is_transit = (peer_flags & PEER_FLAGS_TRANSIT) != 0;

        PeerInfo {
            metric,
            is_customer,
            is_transit,
        }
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
}

#[cfg(test)]
mod test {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    use crate::{
        NodeId,
        lsa::{
            AttrKey, AttrValue, Lsa, PeerInfo, Valid,
            valid::{Local, get::ATTR_TYPE_VERSION},
        },
    };

    #[test]
    fn test() {
        let pkey = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap();

        let local_id = NodeId::from_pkey(&pkey).unwrap();

        let mut lsa = Lsa::<Valid<Local>>::new(pkey, Some("test_get"));

        let peer_id = NodeId::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f,
        ]);

        lsa.add_peer(
            &peer_id,
            &PeerInfo {
                metric: 12345,
                is_customer: true,
                is_transit: true,
            },
        );

        let version = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        lsa.root.attr_set.insert(
            AttrKey::new(ATTR_TYPE_VERSION),
            AttrValue::new(true, version),
        );

        let lsa = lsa.sign_internal();

        assert_eq!(lsa.adv_path(), &[local_id]);

        assert_eq!(lsa.adv_path_len(), 1);

        assert_eq!(*lsa.adv_path_element(0), local_id);

        assert!(lsa.adv_path_contains(&local_id));

        assert_eq!(lsa.peers().collect::<Vec<_>>().len(), 1);

        for (peer_id2, peer_info) in lsa.peers() {
            assert_eq!(peer_id, *peer_id2);

            assert_eq!(peer_info.metric, 12345);
            assert_eq!(peer_info.is_customer, true);
            assert_eq!(peer_info.is_transit, true);
        }

        assert_eq!(lsa.peer_info(&peer_id).unwrap().metric, 12345);
        assert_eq!(lsa.peer_info(&peer_id).unwrap().is_customer, true);
        assert_eq!(lsa.peer_info(&peer_id).unwrap().is_transit, true);

        assert_eq!(lsa.node_name().unwrap(), "test_get");

        assert_eq!(lsa.version(), u64::from_be_bytes(*version));
    }
}
