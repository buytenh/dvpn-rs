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

use std::{mem::size_of, str};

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
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_PUBKEY,
            ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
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

    fn validate_all(&self) -> Result<(), String> {
        self.validate_signature(self.validate_pubkey()?)?;

        self.validate_adv_path()?;
        self.validate_peers()?;
        self.validate_node_name()?;
        self.validate_version()?;

        Ok(())
    }

    fn validate_adv_path(&self) -> Result<(), String> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_ADV_PATH)) {
            None => Err("ADV_PATH missing".to_owned()),
            Some(val) => match val.is_signed {
                true => Err("ADV_PATH is signed".to_owned()),
                false => match &val.data {
                    AttrData::Set(_) => Err("ADV_PATH is a TLV".to_owned()),
                    AttrData::Value(val) => {
                        let len = val.len();

                        if (len % NODE_ID_LEN) != 0 {
                            Err(format!("ADV_PATH has invalid length {}", len))
                        } else if len < NODE_ID_LEN {
                            Err("ADV_PATH is empty".to_owned())
                        } else if val[len - NODE_ID_LEN..] != self.id.id()[..] {
                            Err("ADV_PATH doesn't start with node ID".to_owned())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_peers(&self) -> Result<(), String> {
        for (k, v) in &self.root.attr_set {
            if k.attr_type == ATTR_TYPE_PEER {
                Self::validate_peer(k, v)?;
            }
        }

        Ok(())
    }

    fn validate_peer(k: &AttrKey, v: &AttrValue) -> Result<(), String> {
        match k.key {
            None => Err("PEER found without key".to_owned()),
            Some(ref key) => match key[..].try_into() {
                Err(_) => Err(format!("PEER found with invalid key ({:02x?})", key)),
                Ok(id) => {
                    let id = NodeId::new(id);

                    match v.is_signed {
                        false => Err(format!("PEER {} is not signed", id)),
                        true => match v.data {
                            AttrData::Value(_) => Err(format!("PEER {} has non-TLV payload", id)),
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

    fn validate_peer_metric(peer_id: &NodeId, val: &AttrSet) -> Result<(), String> {
        match val.attr_set.get(&AttrKey::new(PEER_ATTR_TYPE_METRIC)) {
            None => Err(format!("PEER {} has no METRIC", peer_id)),
            Some(val) => match val.is_signed {
                false => Err(format!("PEER {} has METRIC that is not signed", peer_id)),
                true => match &val.data {
                    AttrData::Set(_) => Err(format!("PEER {} has METRIC that is a TLV", peer_id)),
                    AttrData::Value(val) => {
                        if val.len() != size_of::<u16>() {
                            Err(format!("PEER {} has incorrectly sized METRIC", peer_id))
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_peer_flags(peer_id: &NodeId, val: &AttrSet) -> Result<(), String> {
        match val.attr_set.get(&AttrKey::new(PEER_ATTR_TYPE_FLAGS)) {
            None => Err(format!("PEER {} has no PEER_FLAGS", peer_id)),
            Some(val) => match val.is_signed {
                false => Err(format!(
                    "PEER {} has PEER_FLAGS that is not signed",
                    peer_id
                )),
                true => match &val.data {
                    AttrData::Set(_) => {
                        Err(format!("PEER {} has PEER_FLAGS that is a TLV", peer_id))
                    }
                    AttrData::Value(val) => {
                        if val.len() != size_of::<u8>() {
                            Err(format!("PEER {} has incorrectly sized PEER_FLAGS", peer_id))
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_node_name(&self) -> Result<(), String> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_NODE_NAME)) {
            None => Ok(()),
            Some(val) => match val.is_signed {
                false => Err("NODE_NAME is not signed".to_owned()),
                true => match &val.data {
                    AttrData::Set(_) => Err("NODE_NAME is a TLV".to_owned()),
                    AttrData::Value(val) => {
                        if str::from_utf8(&val[..]).is_err() {
                            Err("NODE_NAME is not valid UTF-8".to_owned())
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_version(&self) -> Result<(), String> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_VERSION)) {
            None => Err("VERSION missing".to_owned()),
            Some(val) => match val.is_signed {
                false => Err("VERSION is not signed".to_owned()),
                true => match &val.data {
                    AttrData::Set(_) => Err("VERSION is a TLV".to_owned()),
                    AttrData::Value(val) => {
                        let len = val.len();

                        if len != size_of::<u64>() {
                            Err(format!("VERSION has invalid length {}", len))
                        } else {
                            Ok(())
                        }
                    }
                },
            },
        }
    }

    fn validate_pubkey(&self) -> Result<PKey<Public>, String> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_PUBKEY)) {
            None => Err("PUBKEY missing".to_owned()),
            Some(val) => match val.is_signed {
                false => Err("PUBKEY is not signed".to_owned()),
                true => match &val.data {
                    AttrData::Set(_) => Err("PUBKEY is a TLV".to_owned()),
                    AttrData::Value(val) => match PKey::public_key_from_der(val) {
                        Err(_) => Err("PUBKEY has invalid format".to_owned()),
                        Ok(pkey) => {
                            if let Ok(rsa) = pkey.rsa() {
                                if rsa.size() < 128 {
                                    return Err(format!(
                                        "PUBKEY is too small ({} RSA bits)",
                                        8 * rsa.size()
                                    ));
                                }
                            } else if let Ok(ec) = pkey.ec_key() {
                                if ec.group().order_bits() < 192 {
                                    return Err(format!(
                                        "PUBKEY is too small (EC group order is {} bits)",
                                        ec.group().order_bits()
                                    ));
                                }
                            } else {
                                return Err(
                                    "PUBKEY can't be decoded as RSA key or EC key".to_string()
                                );
                            }

                            // TODO: audit .unwrap()
                            let node_id = NodeId::from_pkey(&pkey).unwrap();

                            if node_id != self.id {
                                Err(format!(
                                    "PUBKEY hash doesn't match node ID ({:02x?} versus {:02x?})",
                                    node_id, self.id
                                ))
                            } else {
                                Ok(pkey)
                            }
                        }
                    },
                },
            },
        }
    }

    fn validate_signature(&self, pkey: PKey<Public>) -> Result<(), String> {
        match self.root.attr_set.get(&AttrKey::new(ATTR_TYPE_SIGNATURE)) {
            None => Err("SIGNATURE missing".to_owned()),
            Some(val) => match val.is_signed {
                true => Err("SIGNATURE is signed".to_owned()),
                false => match &val.data {
                    AttrData::Set(_) => Err("SIGNATURE is a TLV".to_owned()),
                    AttrData::Value(val) => {
                        if let Ok(verify_result) = Verifier::new(MessageDigest::sha256(), &pkey)
                            .unwrap()
                            .verify_oneshot(val, &self.serialise_for_signature_check())
                        {
                            if verify_result {
                                Ok(())
                            } else {
                                Err("SIGNATURE verification failed".to_owned())
                            }
                        } else {
                            Err("SIGNATURE parsing failed".to_owned())
                        }
                    }
                },
            },
        }
    }

    fn serialise_for_signature_check(&self) -> Box<[u8]> {
        self.serialise_internal(true)
    }
}

#[cfg(test)]
mod test {
    use std::collections::BTreeMap;

    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
    };

    use crate::{
        NodeId, lsa,
        lsa::{
            AttrKey, AttrSet, AttrValue, Lsa, PeerInfo, Valid,
            valid::{
                Local,
                validate::{
                    ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_PUBKEY,
                    ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS,
                    PEER_ATTR_TYPE_METRIC,
                },
            },
        },
    };

    #[test]
    fn test_adv_path() {
        let lsa = test_lsa_local();

        {
            let mut lsa = lsa.clone();

            lsa.root.attr_set.remove(&AttrKey::new(ATTR_TYPE_ADV_PATH));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH missing"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap()
                .is_signed = true;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH is signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap() = AttrValue::new_set(false, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap() = AttrValue::new(false, &[0x00][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH has invalid length 1"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap() = AttrValue::new(false, &[][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH is empty"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
                .unwrap()
                .data
                .value_mut()
                .unwrap()[0] ^= 0xff;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "ADV_PATH doesn't start with node ID"
            );
        }
    }

    #[test]
    fn test_peer() {
        let mut lsa = test_lsa_local();

        let peer_id = NodeId::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f,
        ]);

        lsa.add_peer(
            &peer_id,
            &PeerInfo {
                metric: 0,
                is_customer: false,
                is_transit: false,
            },
        );

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .insert(AttrKey::new(ATTR_TYPE_PEER), AttrValue::new(true, &[][..]));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER found without key"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root.attr_set.insert(
                AttrKey::new_with_key(ATTR_TYPE_PEER, &[0x00][..]),
                AttrValue::new(true, &[][..]),
            );

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER found with invalid key ([00])"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap() = AttrValue::new(true, &[][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has non-TLV payload"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .remove(&AttrKey::new(PEER_ATTR_TYPE_METRIC));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has no METRIC"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_METRIC))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has METRIC that is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_METRIC))
                .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has METRIC that is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_METRIC))
                .unwrap() = AttrValue::new(true, &[0x00][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has incorrectly sized METRIC"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .remove(&AttrKey::new(PEER_ATTR_TYPE_FLAGS));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has no PEER_FLAGS"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_FLAGS))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has PEER_FLAGS that is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_FLAGS))
                .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has PEER_FLAGS that is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id.id()[..]))
                .unwrap()
                .data
                .set_mut()
                .unwrap()
                .attr_set
                .get_mut(&AttrKey::new(PEER_ATTR_TYPE_FLAGS))
                .unwrap() = AttrValue::new(true, &[0x00, 0x00][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PEER 000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g has incorrectly sized PEER_FLAGS"
            );
        }
    }

    #[test]
    fn test_node_name() {
        let lsa = test_lsa_local();

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_NODE_NAME))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "NODE_NAME is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_NODE_NAME))
                .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "NODE_NAME is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_NODE_NAME))
                .unwrap() = AttrValue::new(true, &[0xff][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "NODE_NAME is not valid UTF-8"
            );
        }
    }

    #[test]
    fn test_version() {
        let lsa = test_lsa_local();

        {
            let mut lsa = lsa.clone();

            lsa.root.attr_set.remove(&AttrKey::new(ATTR_TYPE_VERSION));

            let lsa = lsa::deserialise(lsa.sign_internal().serialise())
                .unwrap()
                .unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "VERSION missing"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_VERSION))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign_internal().serialise())
                .unwrap()
                .unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "VERSION is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_VERSION))
                .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign_internal().serialise())
                .unwrap()
                .unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "VERSION is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_VERSION))
                .unwrap() = AttrValue::new(true, &[0x00][..]);

            let lsa = lsa::deserialise(lsa.sign_internal().serialise())
                .unwrap()
                .unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "VERSION has invalid length 1"
            );
        }
    }

    #[test]
    fn test_pubkey() {
        let lsa = test_lsa_local();

        {
            let mut lsa = lsa.clone();

            lsa.root.attr_set.remove(&AttrKey::new(ATTR_TYPE_PUBKEY));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY missing"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap()
                .is_signed = false;

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY is not signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new(true, &[0x00][..]);

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY has invalid format"
            );
        }

        {
            let mut lsa = lsa.clone();

            let other_key = PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new(true, other_key.public_key_to_der().unwrap());

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY is too small (512 RSA bits)"
            );
        }

        {
            let mut lsa = lsa.clone();

            let other_key = PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new(true, other_key.public_key_to_der().unwrap());

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY is too small (EC group order is 112 bits)"
            );
        }

        {
            let mut lsa = lsa.clone();

            let other_key = PKey::generate_ed25519().unwrap();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new(true, other_key.public_key_to_der().unwrap());

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "PUBKEY can't be decoded as RSA key or EC key"
            );
        }

        {
            let mut lsa = lsa.clone();

            let other_key = PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
            )
            .unwrap();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_PUBKEY))
                .unwrap() = AttrValue::new(true, other_key.public_key_to_der().unwrap());

            let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

            assert!(
                lsa.validate()
                    .unwrap_err()
                    .first_validation_error()
                    .starts_with("PUBKEY hash doesn't match node ID (")
            );
        }
    }

    #[test]
    fn test_signature() {
        let lsa = lsa::deserialise(test_lsa_local().sign().serialise())
            .unwrap()
            .unwrap();

        {
            let mut lsa = lsa.clone();

            lsa.root.attr_set.remove(&AttrKey::new(ATTR_TYPE_SIGNATURE));

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "SIGNATURE missing"
            );
        }

        {
            let mut lsa = lsa.clone();

            lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_SIGNATURE))
                .unwrap()
                .is_signed = true;

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "SIGNATURE is signed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_SIGNATURE))
                .unwrap() = AttrValue::new_set(false, AttrSet::new(BTreeMap::new()));

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "SIGNATURE is a TLV"
            );
        }

        {
            let mut lsa = lsa.clone();

            let lsa2 = lsa::deserialise(test_lsa_local().sign().serialise())
                .unwrap()
                .unwrap();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_SIGNATURE))
                .unwrap() = lsa2
                .root
                .attr_set
                .get(&AttrKey::new(ATTR_TYPE_SIGNATURE))
                .unwrap()
                .clone();

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "SIGNATURE verification failed"
            );
        }

        {
            let mut lsa = lsa.clone();

            *lsa.root
                .attr_set
                .get_mut(&AttrKey::new(ATTR_TYPE_SIGNATURE))
                .unwrap() = AttrValue::new(false, &[0x00][..]);

            assert_eq!(
                lsa.validate().unwrap_err().first_validation_error(),
                "SIGNATURE parsing failed"
            );
        }
    }

    fn test_lsa_local() -> Lsa<Valid<Local>> {
        Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
            )
            .unwrap(),
            Some("testnode"),
        )
    }
}
