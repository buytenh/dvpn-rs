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
        AttrData, AttrKey, AttrSet, AttrValue, Lsa,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_VERSION,
            PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
        },
        valid::{PEER_FLAGS_CUSTOMER, PEER_FLAGS_TRANSIT, PeerInfo, Valid},
    },
};

impl<T> Lsa<Valid<T>> {
    // TODO: Remove the allow() directive once this has a user
    #[allow(dead_code)]
    pub fn adv_path(&self) -> &[NodeId] {
        let value = self
            .root
            .attr_set
            .get(&AttrKey {
                attr_type: ATTR_TYPE_ADV_PATH,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            return NodeId::slice_from_bytes(val).unwrap();
        }

        panic!();
    }

    pub fn adv_path_len(&self) -> usize {
        let value = self
            .root
            .attr_set
            .get(&AttrKey {
                attr_type: ATTR_TYPE_ADV_PATH,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            return val.len() / NODE_ID_LEN;
        }

        panic!();
    }

    pub fn adv_path_element(&self, index: usize) -> &NodeId {
        let value = self
            .root
            .attr_set
            .get(&AttrKey {
                attr_type: ATTR_TYPE_ADV_PATH,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            let offset = index * NODE_ID_LEN;

            let node_id_bytes: &[u8; NODE_ID_LEN] =
                val[offset..][..NODE_ID_LEN].try_into().unwrap();

            return node_id_bytes.into();
        }

        panic!();
    }

    pub fn adv_path_contains(&self, node_id: &NodeId) -> bool {
        for i in 0..self.adv_path_len() {
            if self.adv_path_element(i) == node_id {
                return true;
            }
        }

        false
    }

    fn peer_metric(val: &AttrSet) -> u16 {
        let value = val
            .attr_set
            .get(&AttrKey {
                attr_type: PEER_ATTR_TYPE_METRIC,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            return u16::from_be_bytes(val[..].try_into().unwrap());
        }

        panic!();
    }

    fn peer_flags(val: &AttrSet) -> u8 {
        let value = val
            .attr_set
            .get(&AttrKey {
                attr_type: PEER_ATTR_TYPE_FLAGS,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            return u8::from_be_bytes(val[..].try_into().unwrap());
        }

        panic!();
    }

    fn to_peer_info(value: &AttrValue) -> PeerInfo {
        if let AttrData::Set(set) = &value.data {
            let metric = Self::peer_metric(set);

            let peer_flags = Self::peer_flags(set);
            let is_customer = (peer_flags & PEER_FLAGS_CUSTOMER) != 0;
            let is_transit = (peer_flags & PEER_FLAGS_TRANSIT) != 0;

            return PeerInfo {
                metric,
                is_customer,
                is_transit,
            };
        }

        panic!();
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
        let value = self.root.attr_set.get(&AttrKey {
            attr_type: ATTR_TYPE_PEER,
            key: Some(peer_id.id()[..].into()),
        })?;

        Some(Self::to_peer_info(value))
    }

    pub fn node_name(&self) -> Option<&str> {
        let value = self.root.attr_set.get(&AttrKey {
            attr_type: ATTR_TYPE_NODE_NAME,
            key: None,
        })?;

        if let AttrData::Value(val) = &value.data {
            return Some(str::from_utf8(&val[..]).unwrap());
        }

        panic!();
    }

    pub fn version(&self) -> u64 {
        let value = self
            .root
            .attr_set
            .get(&AttrKey {
                attr_type: ATTR_TYPE_VERSION,
                key: None,
            })
            .unwrap();

        if let AttrData::Value(val) = &value.data {
            return u64::from_be_bytes(val[..].try_into().unwrap());
        }

        panic!();
    }
}
