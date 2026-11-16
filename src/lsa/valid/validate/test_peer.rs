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

use std::collections::BTreeMap;

use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::PKey,
};

use crate::{
    NodeId, lsa,
    lsa::{
        AttrKey, AttrSet, AttrValue, Lsa, PeerInfo, Valid,
        attr::{ATTR_TYPE_PEER, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC},
        valid::Local,
    },
};

#[test]
fn test() {
    let mut lsa = Lsa::<Valid<Local>>::new(
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap(),
        Some("test_peer"),
    );

    let peer_id_bytes = &[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f,
    ];

    lsa.add_peer(
        &NodeId::new(peer_id_bytes),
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
            .get_mut(&AttrKey::new_with_key(ATTR_TYPE_PEER, &peer_id_bytes[..]))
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
