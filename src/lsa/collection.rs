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
    fmt::{Display, Error, Formatter},
    mem::replace,
    sync::Arc,
};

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

    fn key<'a>(&'a self, key: &'a AttrKey, value: &'a AttrValue) -> LsaCollectionKey<'a, Self> {
        LsaCollectionKey {
            lsa_collection: self,
            key,
            value,
        }
    }

    fn value<'a>(&'a self, key: &'a AttrKey, value: &'a AttrValue) -> LsaCollectionValue<'a, Self> {
        LsaCollectionValue {
            lsa_collection: self,
            key,
            value,
        }
    }
}

pub struct LsaCollectionKey<'a, T: ?Sized> {
    lsa_collection: &'a T,
    key: &'a AttrKey,
    value: &'a AttrValue,
}

impl<'a, T: LsaCollection> Display for LsaCollectionKey<'a, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        if self.key.attr_type == ATTR_TYPE_ADV_PATH && self.key.key.is_none() {
            write!(f, "ADV_PATH")
        } else if self.key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = self.key.key.as_deref()
            && key.len() == NODE_ID_LEN
        {
            write!(
                f,
                "PEER{}({})",
                value_signed(self.value),
                self.lsa_collection.lsa_name_base32(<&NodeId>::from(
                    TryInto::<&[u8; NODE_ID_LEN]>::try_into(&key[..]).unwrap()
                ))
            )
        } else if self.key.attr_type == ATTR_TYPE_NODE_NAME && self.key.key.is_none() {
            write!(f, "NODE_NAME{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_VERSION && self.key.key.is_none() {
            write!(f, "VERSION{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_PUBKEY && self.key.key.is_none() {
            write!(f, "PUBKEY{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_SIGNATURE && self.key.key.is_none() {
            write!(f, "SIGNATURE{}", value_signed(self.value))
        } else {
            write!(f, "{:?}", self.key)
        }
    }
}

pub struct LsaCollectionValue<'a, T: ?Sized> {
    lsa_collection: &'a T,
    key: &'a AttrKey,
    value: &'a AttrValue,
}

impl<'a, T: LsaCollection> Display for LsaCollectionValue<'a, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        if self.key.attr_type == ATTR_TYPE_ADV_PATH
            && self.key.key.is_none()
            && let AttrData::Value(val) = &self.value.data
            && let Some(val) = NodeId::slice_from_bytes(val)
        {
            let mut need_space = false;

            for node_id in val.into_iter() {
                if replace(&mut need_space, true) {
                    write!(f, " ")?;
                }

                write!(f, "{}", self.lsa_collection.lsa_name_base32(node_id))?;
            }

            Ok(())
        } else if self.key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = self.key.key.as_deref()
            && key.len() == NODE_ID_LEN
            && let AttrData::Set(set) = &self.value.data
        {
            let mut need_space = false;

            for (key, value) in &set.attr_set {
                if replace(&mut need_space, true) {
                    write!(f, " ")?;
                }

                if key.attr_type == PEER_ATTR_TYPE_METRIC
                    && key.key.is_none()
                    && let AttrData::Value(val) = &value.data
                    && val.len() == size_of::<u16>()
                {
                    write!(
                        f,
                        "metric{}={}",
                        value_signed(value),
                        u16::from_be_bytes(val[..].try_into().unwrap())
                    )?;
                } else if key.attr_type == PEER_ATTR_TYPE_FLAGS
                    && key.key.is_none()
                    && let AttrData::Value(val) = &value.data
                    && val.len() == size_of::<u8>()
                {
                    let flags = val[0];

                    write!(f, "flags{}=", value_signed(value))?;

                    match flags {
                        0 => write!(f, "epeer")?,
                        1 => write!(f, "customer")?,
                        2 => write!(f, "transit")?,
                        3 => write!(f, "ipeer")?,
                        _ => write!(f, "{:#04x}", flags)?,
                    }
                } else {
                    write!(f, "{:?}", value)?;
                }
            }

            Ok(())
        } else if self.key.attr_type == ATTR_TYPE_NODE_NAME
            && self.key.key.is_none()
            && let AttrData::Value(val) = &self.value.data
        {
            write!(f, "{}", String::from_utf8_lossy(val))
        } else if self.key.attr_type == ATTR_TYPE_VERSION
            && self.key.key.is_none()
            && let AttrData::Value(val) = &self.value.data
            && val.len() == size_of::<u64>()
        {
            write!(
                f,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]
            )
        } else if self.key.attr_type == ATTR_TYPE_PUBKEY
            && self.key.key.is_none()
            && let AttrData::Value(_) = &self.value.data
        {
            write!(f, "<pubkey>")
        } else if self.key.attr_type == ATTR_TYPE_SIGNATURE
            && self.key.key.is_none()
            && let AttrData::Value(_) = &self.value.data
        {
            write!(f, "<signature>")
        } else {
            write!(f, "{:?}", self.value)
        }
    }
}

fn value_signed(value: &AttrValue) -> &str {
    if value.is_signed { "(signed)" } else { "" }
}
