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

use openssl::pkey::PKey;

use crate::{
    NODE_ID_LEN, NodeId,
    lsa::{
        AttrKey, AttrValue, Lsa, Valid,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_LOCAL_ADDR, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER,
            ATTR_TYPE_PUBKEY, ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS,
            PEER_ATTR_TYPE_METRIC,
        },
    },
};

pub trait LsaCollection {
    type T;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<Self::T>>>>;

    fn iter(&self) -> impl Iterator<Item = (&NodeId, &Arc<Lsa<Valid<Self::T>>>)>;

    fn lsa_name_and_base32hex(&self, node_id: &NodeId) -> String {
        self.best_lsa(node_id)
            .map(|lsa| lsa.name_and_base32hex())
            .unwrap_or_else(|| format!("{}", node_id))
    }

    fn lsa_name_or_base32hex(&self, node_id: &NodeId) -> String {
        self.best_lsa(node_id)
            .map(|lsa| lsa.name_or_base32hex())
            .unwrap_or_else(|| format!("{}", node_id))
    }

    fn lsa_name_or_hex(&self, node_id: &NodeId) -> String {
        self.best_lsa(node_id)
            .map(|lsa| lsa.name_or_hex())
            .unwrap_or_else(|| format!("{:#x}", node_id))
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
            f.write_str("ADV_PATH")
        } else if self.key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = self.key.key.as_deref()
            && let Ok(key) = TryInto::<&[u8; NODE_ID_LEN]>::try_into(key)
        {
            write!(
                f,
                "PEER{}({})",
                value_signed(self.value),
                self.lsa_collection
                    .lsa_name_or_base32hex(<&NodeId>::from(key))
            )
        } else if self.key.attr_type == ATTR_TYPE_NODE_NAME && self.key.key.is_none() {
            write!(f, "NODE_NAME{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_VERSION && self.key.key.is_none() {
            write!(f, "VERSION{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_PUBKEY && self.key.key.is_none() {
            write!(f, "PUBKEY{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_SIGNATURE && self.key.key.is_none() {
            write!(f, "SIGNATURE{}", value_signed(self.value))
        } else if self.key.attr_type == ATTR_TYPE_LOCAL_ADDR && self.key.key.is_none() {
            write!(f, "LOCAL_ADDR{}", value_signed(self.value))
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
            && let Some(val) = self.value.data.value()
            && let Some(val) = NodeId::slice_from_bytes(val)
        {
            let mut need_space = false;

            for node_id in val {
                if replace(&mut need_space, true) {
                    f.write_str(" ")?;
                }

                f.write_str(&self.lsa_collection.lsa_name_or_base32hex(node_id))?;
            }

            Ok(())
        } else if self.key.attr_type == ATTR_TYPE_PEER
            && let Some(key) = self.key.key.as_deref()
            && key.len() == NODE_ID_LEN
            && let Some(set) = self.value.data.set()
        {
            let mut need_space = false;

            for (key, value) in &set.attr_set {
                if replace(&mut need_space, true) {
                    f.write_str(" ")?;
                }

                if key.attr_type == PEER_ATTR_TYPE_METRIC
                    && key.key.is_none()
                    && let Some(val) = value.data.value()
                    && let Ok(val) = TryInto::<&[u8; 2]>::try_into(val)
                {
                    write!(
                        f,
                        "metric{}={}",
                        value_signed(value),
                        u16::from_be_bytes(*val)
                    )?;
                } else if key.attr_type == PEER_ATTR_TYPE_FLAGS
                    && key.key.is_none()
                    && let Some(val) = value.data.value()
                    && let Ok(val) = TryInto::<&[u8; 1]>::try_into(val)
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
            && let Some(val) = self.value.data.value()
        {
            f.write_str(&String::from_utf8_lossy(val))
        } else if self.key.attr_type == ATTR_TYPE_VERSION
            && self.key.key.is_none()
            && let Some(val) = self.value.data.value()
            && let Ok(val) = TryInto::<&[u8; 8]>::try_into(val)
        {
            write!(
                f,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]
            )
        } else if self.key.attr_type == ATTR_TYPE_PUBKEY
            && self.key.key.is_none()
            && let Some(val) = self.value.data.value()
        {
            if let Ok(pkey) = PKey::public_key_from_der(val) {
                if let Ok(rsa) = pkey.rsa() {
                    write!(f, "<pubkey rsa{}>", 8 * rsa.size())
                } else if let Ok(ec) = pkey.ec_key() {
                    if let Some(curve_name) = ec.group().curve_name()
                        && let Ok(name) = curve_name.short_name()
                    {
                        write!(f, "<pubkey {}>", name)
                    } else {
                        f.write_str("<pubkey unknown ec curve>")
                    }
                } else {
                    f.write_str("<pubkey unknown type>")
                }
            } else {
                f.write_str("<pubkey invalid DER>")
            }
        } else if self.key.attr_type == ATTR_TYPE_SIGNATURE
            && self.key.key.is_none()
            && self.value.data.is_value()
        {
            f.write_str("<signature>")
        } else if self.key.attr_type == ATTR_TYPE_LOCAL_ADDR
            && self.key.key.is_none()
            && let Some(val) = self.value.data.value()
        {
            f.write_str(&String::from_utf8_lossy(val))
        } else {
            write!(f, "{:?}", self.value)
        }
    }
}

fn value_signed(value: &AttrValue) -> &str {
    if value.is_signed { "(signed)" } else { "" }
}
