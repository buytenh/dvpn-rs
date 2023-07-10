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

use std::{cmp::Ordering, sync::Arc};

use crate::lsa::{
    Lsa, Valid,
    valid::{Remote, Rib},
};

#[derive(Debug)]
pub enum LocRibLsa {
    Valid(Arc<Lsa<Valid<Rib>>>),

    // TODO: Remove the allow() directive once .1 has a user
    #[allow(unused)]
    Invalid(Arc<Lsa<Valid<Remote>>>, String),
}

impl Eq for LocRibLsa {}

impl Ord for LocRibLsa {
    fn cmp(&self, other: &Self) -> Ordering {
        match self {
            LocRibLsa::Valid(a) => match other {
                LocRibLsa::Valid(b) => b.version().cmp(&a.version()).then_with(|| {
                    a.adv_path_len()
                        .cmp(&b.adv_path_len())
                        .then_with(|| Arc::as_ptr(a).cmp(&Arc::as_ptr(b)))
                }),
                LocRibLsa::Invalid(_, _) => Ordering::Less,
            },
            LocRibLsa::Invalid(a, _) => match other {
                LocRibLsa::Valid(_) => Ordering::Greater,
                LocRibLsa::Invalid(b, _) => b.version().cmp(&a.version()).then_with(|| {
                    a.adv_path_len()
                        .cmp(&b.adv_path_len())
                        .then_with(|| Arc::as_ptr(a).cmp(&Arc::as_ptr(b)))
                }),
            },
        }
    }
}

impl PartialEq for LocRibLsa {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl PartialOrd for LocRibLsa {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
