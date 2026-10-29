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
    NODE_ID_LEN, NodeId,
    lsa::{
        AttrData, AttrKey, AttrValue, Lsa, Valid,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_PUBKEY,
            ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
        },
    },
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

    fn format_key(&self, key: &AttrKey, value: &AttrValue) -> String {
        if key.attr_type == ATTR_TYPE_ADV_PATH && key.key.is_none() {
            format!("ADV_PATH")
        } else if key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = key.key.as_deref()
            && key.len() == NODE_ID_LEN
        {
            format!(
                "PEER{}({})",
                value_signed(value),
                self.lsa_name_base32(<&NodeId>::from(
                    TryInto::<&[u8; NODE_ID_LEN]>::try_into(&key[..]).unwrap()
                ))
            )
        } else if key.attr_type == ATTR_TYPE_NODE_NAME && key.key.is_none() {
            format!("NODE_NAME{}", value_signed(value))
        } else if key.attr_type == ATTR_TYPE_VERSION && key.key.is_none() {
            format!("VERSION{}", value_signed(value))
        } else if key.attr_type == ATTR_TYPE_PUBKEY && key.key.is_none() {
            format!("PUBKEY{}", value_signed(value))
        } else if key.attr_type == ATTR_TYPE_SIGNATURE && key.key.is_none() {
            format!("SIGNATURE{}", value_signed(value))
        } else {
            format!("{:?}", key)
        }
    }

    fn format_value(&self, key: &AttrKey, value: &AttrValue) -> String {
        if key.attr_type == ATTR_TYPE_ADV_PATH
            && key.key.is_none()
            && let AttrData::Value(val) = &value.data
            && let Some(val) = NodeId::slice_from_bytes(val)
        {
            val.into_iter()
                .map(|node_id| self.lsa_name_base32(node_id))
                .collect::<Vec<String>>()
                .join(" ")
        } else if key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = key.key.as_deref()
            && key.len() == NODE_ID_LEN
            && let AttrData::Set(set) = &value.data
        {
            set.attr_set
                .iter()
                .map(|(key, value)| {
                    if key.attr_type == PEER_ATTR_TYPE_METRIC
                        && key.key.is_none()
                        && let AttrData::Value(val) = &value.data
                        && val.len() == size_of::<u16>()
                    {
                        format!(
                            "metric{}={}",
                            value_signed(value),
                            u16::from_be_bytes(val[..].try_into().unwrap())
                        )
                    } else if key.attr_type == PEER_ATTR_TYPE_FLAGS
                        && key.key.is_none()
                        && let AttrData::Value(val) = &value.data
                        && val.len() == size_of::<u8>()
                    {
                        let flags = val[0];

                        format!(
                            "metric{}={}",
                            value_signed(value),
                            match flags {
                                0 => format!("epeer"),
                                1 => format!("customer"),
                                2 => format!("transit"),
                                3 => format!("ipeer"),
                                _ => format!("{:#04x}", flags),
                            },
                        )
                    } else {
                        format!("{:?}", value)
                    }
                })
                .collect::<Vec<String>>()
                .join(" ")
        } else if key.attr_type == ATTR_TYPE_NODE_NAME
            && key.key.is_none()
            && let AttrData::Value(val) = &value.data
        {
            String::from_utf8_lossy(val).into_owned()
        } else if key.attr_type == ATTR_TYPE_VERSION
            && key.key.is_none()
            && let AttrData::Value(val) = &value.data
            && val.len() == size_of::<u64>()
        {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]
            )
        } else if key.attr_type == ATTR_TYPE_PUBKEY
            && key.key.is_none()
            && let AttrData::Value(_) = &value.data
        {
            format!("<pubkey>")
        } else if key.attr_type == ATTR_TYPE_SIGNATURE
            && key.key.is_none()
            && let AttrData::Value(_) = &value.data
        {
            format!("<signature>")
        } else {
            format!("{:?}", value)
        }
    }
}

fn value_signed(value: &AttrValue) -> &str {
    if value.is_signed { "(signed)" } else { "" }
}
