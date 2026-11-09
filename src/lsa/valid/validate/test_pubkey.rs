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
    rsa::Rsa,
};

use crate::{
    lsa,
    lsa::{AttrKey, AttrSet, AttrValue, Lsa, Valid, attr::ATTR_TYPE_PUBKEY, valid::Local},
};

#[test]
fn test() {
    let lsa = Lsa::<Valid<Local>>::new(
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap(),
        Some("test_pubkey"),
    );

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
