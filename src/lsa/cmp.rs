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
fn test() {
    assert!(AttrKey::new(1) < AttrKey::new(2));

    assert_eq!(AttrKey::new(1), AttrKey::new(1));

    assert!(AttrKey::new(2) > AttrKey::new(1));

    assert!(AttrKey::new(1) < AttrKey::new_with_key(1, &[0x00u8][..]));

    assert_eq!(
        AttrKey::new_with_key(1, &[0x00u8][..]),
        AttrKey::new_with_key(1, &[0x00u8][..])
    );

    assert!(
        AttrKey::new_with_key(1, &[0x00u8][..]) < AttrKey::new_with_key(1, &[0x00u8, 0x00u8][..])
    );

    assert!(
        AttrKey::new_with_key(1, &[0x00u8, 0x00][..]) < AttrKey::new_with_key(1, &[0x01u8][..])
    );

    assert!(AttrKey::new_with_key(1, &[0x00u8][..]) < AttrKey::new_with_key(1, &[0x01u8][..]));

    assert!(
        AttrKey::new_with_key(1, &[0x00u8][..]) < AttrKey::new_with_key(1, &[0x01u8, 0x00][..])
    );
}
