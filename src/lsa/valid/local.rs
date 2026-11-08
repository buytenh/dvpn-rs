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

use std::{collections::BTreeMap, time::SystemTime};

use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    sign::Signer,
};
use tracing::{debug, warn};

use crate::{
    NodeId,
    lsa::{
        AttrData, AttrKey, AttrSet, AttrValue, Lsa,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_PUBKEY,
            ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
        },
        valid::{PEER_FLAGS_CUSTOMER, PEER_FLAGS_TRANSIT, PeerInfo, Rib, Valid},
    },
};

#[derive(Clone, Debug)]
pub struct Local {
    pkey: PKey<Private>,
}

impl Lsa<Valid<Local>> {
    pub fn new(pkey: PKey<Private>, node_name: Option<&str>) -> Lsa<Valid<Local>> {
        let node_id = NodeId::from_pkey(&pkey).unwrap();

        let mut attr_set = BTreeMap::new();

        attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_ADV_PATH,
                key: None,
            },
            AttrValue {
                is_signed: false,
                data: AttrData::Value(node_id.id()[..].into()),
            },
        );

        if let Some(node_name) = node_name {
            attr_set.insert(
                AttrKey {
                    attr_type: ATTR_TYPE_NODE_NAME,
                    key: None,
                },
                AttrValue {
                    is_signed: true,
                    data: AttrData::Value(node_name.as_bytes().into()),
                },
            );
        }

        attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_VERSION,
                key: None,
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Value(Box::new((Self::system_time_version() - 1).to_be_bytes())),
            },
        );

        attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_PUBKEY,
                key: None,
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Value(pkey.public_key_to_der().unwrap().into_boxed_slice()),
            },
        );

        Lsa {
            id: node_id,
            root: AttrSet { attr_set },
            state: Valid {
                kind: Local { pkey },
            },
        }
    }

    fn system_time_version() -> u64 {
        (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs())
            << 8
    }

    pub fn add_peer(&mut self, node_id: &NodeId, info: &PeerInfo) {
        let mut attr_set = BTreeMap::new();

        attr_set.insert(
            AttrKey {
                attr_type: PEER_ATTR_TYPE_METRIC,
                key: None,
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Value(Box::new(info.metric.to_be_bytes())),
            },
        );

        attr_set.insert(
            AttrKey {
                attr_type: PEER_ATTR_TYPE_FLAGS,
                key: None,
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Value(Box::new([if info.is_customer {
                    PEER_FLAGS_CUSTOMER
                } else {
                    0
                } | if info.is_transit {
                    PEER_FLAGS_TRANSIT
                } else {
                    0
                }])),
            },
        );

        self.root.attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_PEER,
                key: Some(node_id.id()[..].into()),
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Set(AttrSet { attr_set }),
            },
        );
    }

    pub fn del_peer(&mut self, node_id: &NodeId) {
        self.root.attr_set.remove(&AttrKey {
            attr_type: ATTR_TYPE_PEER,
            key: Some(node_id.id()[..].into()),
        });
    }

    pub fn sign(&mut self) -> Lsa<Valid<Rib>> {
        let new_version = self.version() + 1;

        debug!(
            local_id = ?self.id(),
            new_version = format_args!("{:#012x}", new_version),
            "bumping local LSA version"
        );

        let system_time_version = Self::system_time_version();

        if new_version >= system_time_version {
            warn!(
                local_id = ?self.id(),
                new_version = format_args!("{:#012x}", new_version),
                system_time_version = format_args!("{:#012x}", system_time_version),
                "new local LSA version is beyond current time"
            );
        }

        self.root.attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_VERSION,
                key: None,
            },
            AttrValue {
                is_signed: true,
                data: AttrData::Value(Box::new(new_version.to_be_bytes())),
            },
        );

        let mut lsa_signed = Lsa {
            id: self.id,
            root: self.root.clone(),
            state: Valid { kind: () },
        };

        lsa_signed.root.attr_set.insert(
            AttrKey {
                attr_type: ATTR_TYPE_SIGNATURE,
                key: None,
            },
            AttrValue {
                is_signed: false,
                data: AttrData::Value(
                    Signer::new(MessageDigest::sha256(), &self.state.kind.pkey)
                        .unwrap()
                        .sign_oneshot_to_vec(&self.serialise_for_signature())
                        .unwrap()
                        .into_boxed_slice(),
                ),
            },
        );

        Lsa::<Valid<Rib>>::new(lsa_signed.id, lsa_signed.root)
    }

    fn serialise_for_signature(&self) -> Box<[u8]> {
        self.serialise_internal(true)
    }
}

#[cfg(test)]
mod test {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
    };

    use crate::{
        lsa,
        lsa::{
            Lsa, Valid,
            valid::{Local, Rib},
        },
    };

    #[test]
    fn test_ec() {
        let lsa: Lsa<Valid<Rib>> = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
            )
            .unwrap(),
            Some("testnode"),
        )
        .sign();

        let _ = lsa::deserialise(lsa.serialise())
            .unwrap()
            .unwrap()
            .validate()
            .unwrap();
    }

    #[test]
    fn test_rsa() {
        let lsa: Lsa<Valid<Rib>> =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap(), None)
                .sign();

        let _ = lsa::deserialise(lsa.serialise())
            .unwrap()
            .unwrap()
            .validate()
            .unwrap();
    }
}
