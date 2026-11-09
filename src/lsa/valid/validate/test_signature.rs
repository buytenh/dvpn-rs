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
    lsa,
    lsa::{AttrKey, AttrSet, AttrValue, Lsa, Valid, attr::ATTR_TYPE_SIGNATURE, valid::Local},
};

#[test]
fn test() {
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
        Some("test_signature"),
    )
}
