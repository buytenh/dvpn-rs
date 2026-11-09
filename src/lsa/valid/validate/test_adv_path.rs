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
    lsa::{AttrKey, AttrSet, AttrValue, Lsa, Valid, attr::ATTR_TYPE_ADV_PATH, valid::Local},
};

#[test]
fn test_adv_path() {
    let lsa = Lsa::<Valid<Local>>::new(
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap(),
        Some("test_adv_path"),
    );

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
