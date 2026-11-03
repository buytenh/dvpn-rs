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

use std::cmp::{Ordering, min};

use crate::lsa::AttrKey;

impl Ord for AttrKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.attr_type.cmp(&other.attr_type).then_with(|| {
            if let Some(selfkey) = &self.key
                && let Some(otherkey) = &other.key
            {
                let selflen = selfkey.len();
                let otherlen = otherkey.len();
                let minlen = min(selflen, otherlen);

                selfkey[..minlen]
                    .cmp(&otherkey[..minlen])
                    .then_with(|| selflen.cmp(&otherlen))
            } else {
                self.key.is_some().cmp(&other.key.is_some())
            }
        })
    }
}

impl PartialEq for AttrKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl PartialOrd for AttrKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[test]
fn test_cmp_key() {
    let a = AttrKey {
        attr_type: 1,
        key: None,
    };

    let b = AttrKey {
        attr_type: 2,
        key: None,
    };

    assert!(a < b);
    assert!(a == a);
    assert!(b > a);
}

#[test]
fn test_cmp_key_nokey() {
    let a = AttrKey {
        attr_type: 1,
        key: None,
    };

    let b = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00])),
    };

    assert!(a < b);
    assert!(a == a);
}

#[test]
fn test_cmp_keys() {
    let a = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00])),
    };

    let b = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x01])),
    };

    assert!(a < b);
    assert!(a == a);
}

#[test]
fn test_cmp_prefix() {
    let a = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00, 0x00])),
    };

    let b = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x01])),
    };

    assert!(a < b);
    assert!(a == a);
}

#[test]
fn test_cmp_prefix2() {
    let a = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00])),
    };

    let b = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x01, 0x00])),
    };

    assert!(a < b);
}

#[test]
fn test_cmp_length() {
    let a = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00])),
    };

    let b = AttrKey {
        attr_type: 1,
        key: Some(Box::from([0x00, 0x00])),
    };

    assert!(a < b);
}
