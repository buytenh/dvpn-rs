/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2026 Lennert Buytenhek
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

#[cfg(test)]
mod test_adv_path;

#[cfg(test)]
mod test_local_addr;

#[cfg(test)]
mod test_node_name;

#[cfg(test)]
mod test_peer;

#[cfg(test)]
mod test_pubkey;

#[cfg(test)]
mod test_signature;

#[cfg(test)]
mod test_version;

use std::{borrow::Cow, mem::size_of, str};

use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Public},
    sign::Verifier,
};

use crate::{
    NODE_ID_LEN, NodeId,
    lsa::{
        AttrData, AttrKey, AttrSet, AttrValue, Lsa, Unverified, Valid,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_LOCAL_ADDR, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER,
            ATTR_TYPE_PUBKEY, ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS,
            PEER_ATTR_TYPE_METRIC,
        },
        invalid::Invalid,
        valid::Remote,
    },
};

impl Lsa<Unverified> {
    pub fn validate(self) -> Result<Lsa<Valid<Remote>>, Lsa<Invalid>> {
        let serialised_length = self.serialised_length();

        match self.validate_all() {
            Ok(()) => Ok(Lsa {
                id: self.id,
                root: self.root,
                state: Valid {
                    kind: Remote::new(serialised_length),
                },
            }),
            Err(first_validation_error) => Err(Lsa {
                id: self.id,
                root: self.root,
                state: Invalid::new(serialised_length, first_validation_error),
            }),
        }
    }

    fn validate_all(&self) -> Result<(), Cow<'static, str>> {
        self.validate_signature(self.validate_pubkey()?)?;

        self.validate_adv_path()?;
        self.validate_peers()?;
        self.validate_node_name()?;
        self.validate_version()?;
        self.validate_local_addr()?;

        Ok(())
    }

    fn validate_adv_path(&self) -> Result<(), Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_ADV_PATH)) {
            None => Err("ADV_PATH missing".into()),
            Some(val) => match val.is_signed {
                true => Err("ADV_PATH is signed".into()),
                false => match &val.data {
                    AttrData::Set(_) => Err("ADV_PATH is a TLV".into()),
                    AttrData::Value(val) => {
                        if (val.len() % NODE_ID_LEN) != 0 {
                            Err(format!("ADV_PATH has invalid length {}", val.len()).into())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_peers(&self) -> Result<(), Cow<'static, str>> {
        for (k, v) in &self.root.attr_set {
            if k.attr_type == ATTR_TYPE_PEER {
                Self::validate_peer(k, v)?;
            }
        }

        Ok(())
    }

    fn validate_peer(k: &AttrKey, v: &AttrValue) -> Result<(), Cow<'static, str>> {
        match k.key {
            None => Err("PEER found without key".into()),
            Some(ref key) => match key[..].try_into() {
                Err(_) => Err(format!("PEER found with invalid key ({:02x?})", key).into()),
                Ok(id) => {
                    let id = NodeId::new(id);

                    match v.is_signed {
                        false => Err(format!("PEER {} is not signed", id).into()),
                        true => match v.data {
                            AttrData::Value(_) => {
                                Err(format!("PEER {} has non-TLV payload", id).into())
                            }
                            AttrData::Set(ref val) => {
                                Self::validate_peer_metric(&id, val)?;
                                Self::validate_peer_flags(&id, val)?;
                                Ok(())
                            }
                        },
                    }
                }
            },
        }
    }

    fn validate_peer_metric(peer_id: &NodeId, val: &AttrSet) -> Result<(), Cow<'static, str>> {
        match val.attr_set.get(&AttrKey::new(PEER_ATTR_TYPE_METRIC)) {
            None => Err(format!("PEER {} has no METRIC", peer_id).into()),
            Some(val) => match val.is_signed {
                false => Err(format!("PEER {} has METRIC that is not signed", peer_id).into()),
                true => match &val.data {
                    AttrData::Set(_) => {
                        Err(format!("PEER {} has METRIC that is a TLV", peer_id).into())
                    }
                    AttrData::Value(val) => {
                        if val.len() != size_of::<u16>() {
                            Err(format!("PEER {} has incorrectly sized METRIC", peer_id).into())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_peer_flags(peer_id: &NodeId, val: &AttrSet) -> Result<(), Cow<'static, str>> {
        match val.attr_set.get(&AttrKey::new(PEER_ATTR_TYPE_FLAGS)) {
            None => Err(format!("PEER {} has no PEER_FLAGS", peer_id).into()),
            Some(val) => match val.is_signed {
                false => Err(format!("PEER {} has PEER_FLAGS that is not signed", peer_id).into()),
                true => match &val.data {
                    AttrData::Set(_) => {
                        Err(format!("PEER {} has PEER_FLAGS that is a TLV", peer_id).into())
                    }
                    AttrData::Value(val) => {
                        if val.len() != size_of::<u8>() {
                            Err(format!("PEER {} has incorrectly sized PEER_FLAGS", peer_id).into())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_node_name(&self) -> Result<(), Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_NODE_NAME)) {
            None => Ok(()),
            Some(val) => match val.is_signed {
                false => Err("NODE_NAME is not signed".into()),
                true => match &val.data {
                    AttrData::Set(_) => Err("NODE_NAME is a TLV".into()),
                    AttrData::Value(val) => match str::from_utf8(&val[..]) {
                        Err(_) => Err("NODE_NAME is not valid UTF-8".into()),
                        Ok(str) => {
                            if str.chars().any(|c| c.is_control()) {
                                Err("NODE_NAME contains control characters".into())
                            } else {
                                Ok(())
                            }
                        }
                    },
                },
            },
        }
    }

    fn validate_version(&self) -> Result<(), Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_VERSION)) {
            None => Err("VERSION missing".into()),
            Some(val) => match val.is_signed {
                false => Err("VERSION is not signed".into()),
                true => match &val.data {
                    AttrData::Set(_) => Err("VERSION is a TLV".into()),
                    AttrData::Value(val) => {
                        let len = val.len();

                        if len != size_of::<u64>() {
                            Err(format!("VERSION has invalid length {}", len).into())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_pubkey(&self) -> Result<PKey<Public>, Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_PUBKEY)) {
            None => Err("PUBKEY missing".into()),
            Some(val) => match val.is_signed {
                false => Err("PUBKEY is not signed".into()),
                true => match &val.data {
                    AttrData::Set(_) => Err("PUBKEY is a TLV".into()),
                    AttrData::Value(val) => match PKey::public_key_from_der(val) {
                        Err(_) => Err("PUBKEY has invalid format".into()),
                        Ok(pkey) => {
                            if let Ok(rsa) = pkey.rsa() {
                                if rsa.size() < 128 {
                                    return Err(format!(
                                        "PUBKEY is too small ({} RSA bits)",
                                        8 * rsa.size()
                                    )
                                    .into());
                                }
                            } else if let Ok(ec) = pkey.ec_key() {
                                if ec.group().order_bits() < 192 {
                                    return Err(format!(
                                        "PUBKEY is too small (EC group order is {} bits)",
                                        ec.group().order_bits()
                                    )
                                    .into());
                                }
                            } else {
                                return Err("PUBKEY can't be decoded as RSA key or EC key".into());
                            }

                            let node_id = NodeId::from_der(val);

                            if node_id != self.id {
                                Err(format!(
                                    "PUBKEY hash doesn't match node ID ({:02x?} versus {:02x?})",
                                    node_id, self.id
                                )
                                .into())
                            } else {
                                Ok(pkey)
                            }
                        }
                    },
                },
            },
        }
    }

    fn validate_signature(&self, pkey: PKey<Public>) -> Result<(), Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_SIGNATURE)) {
            None => Err("SIGNATURE missing".into()),
            Some(val) => match val.is_signed {
                true => Err("SIGNATURE is signed".into()),
                false => match &val.data {
                    AttrData::Set(_) => Err("SIGNATURE is a TLV".into()),
                    AttrData::Value(val) => {
                        match Verifier::new(MessageDigest::sha256(), &pkey)
                            .unwrap()
                            .verify_oneshot(val, &self.serialise_for_signature_check())
                        {
                            Err(_) => Err("SIGNATURE parsing failed".into()),
                            Ok(false) => Err("SIGNATURE verification failed".into()),
                            Ok(true) => Ok(()),
                        }
                    }
                },
            },
        }
    }

    fn validate_local_addr(&self) -> Result<(), Cow<'static, str>> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR)) {
            None => Ok(()),
            Some(val) => match val.is_signed {
                false => Err("LOCAL_ADDR is not signed".into()),
                true => match &val.data {
                    AttrData::Set(_) => Err("LOCAL_ADDR is a TLV".into()),
                    AttrData::Value(val) => match str::from_utf8(&val[..]) {
                        Err(_) => Err("LOCAL_ADDR is not valid UTF-8".into()),
                        Ok(str) => {
                            if str.chars().any(|c| c.is_control()) {
                                Err("LOCAL_ADDR contains control characters".into())
                            } else {
                                Ok(())
                            }
                        }
                    },
                },
            },
        }
    }

    fn serialise_for_signature_check(&self) -> Box<[u8]> {
        self.serialise_internal(true)
    }
}
