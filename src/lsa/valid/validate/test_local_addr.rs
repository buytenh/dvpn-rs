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
    lsa::{AttrKey, AttrSet, AttrValue, Lsa, Valid, attr::ATTR_TYPE_LOCAL_ADDR, valid::Local},
};

#[test]
fn test() {
    let mut lsa = Lsa::<Valid<Local>>::new(
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap(),
        Some("test_local_addr"),
    );

    lsa.add_local_addr("abcdef");

    {
        let mut lsa = lsa.clone();

        lsa.root
            .attr_set
            .get_mut(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR))
            .unwrap()
            .is_signed = false;

        let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

        assert_eq!(
            lsa.validate().unwrap_err().first_validation_error(),
            "LOCAL_ADDR is not signed"
        );
    }

    {
        let mut lsa = lsa.clone();

        *lsa.root
            .attr_set
            .get_mut(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR))
            .unwrap() = AttrValue::new_set(true, AttrSet::new(BTreeMap::new()));

        let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

        assert_eq!(
            lsa.validate().unwrap_err().first_validation_error(),
            "LOCAL_ADDR is a TLV"
        );
    }

    {
        let mut lsa = lsa.clone();

        *lsa.root
            .attr_set
            .get_mut(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR))
            .unwrap() = AttrValue::new(true, &[0xff][..]);

        let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

        assert_eq!(
            lsa.validate().unwrap_err().first_validation_error(),
            "LOCAL_ADDR is not valid UTF-8"
        );
    }

    {
        let mut lsa = lsa.clone();

        *lsa.root
            .attr_set
            .get_mut(&AttrKey::new(ATTR_TYPE_LOCAL_ADDR))
            .unwrap() = AttrValue::new(true, &[0x1f][..]);

        let lsa = lsa::deserialise(lsa.sign().serialise()).unwrap().unwrap();

        assert_eq!(
            lsa.validate().unwrap_err().first_validation_error(),
            "LOCAL_ADDR contains control characters"
        );
    }
}
