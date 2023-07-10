/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024 Lennert Buytenhek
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

use std::{cmp::Ordering, collections::HashMap};

use crate::{
    NodeId,
    lsa::{Lsa, Valid},
};

#[derive(Debug)]
pub struct LsaVersionFilter {
    highest_version_seen: HashMap<NodeId, u64>,
}

impl LsaVersionFilter {
    pub fn new() -> LsaVersionFilter {
        LsaVersionFilter {
            highest_version_seen: HashMap::new(),
        }
    }

    pub fn update<T>(&mut self, lsa: &Lsa<Valid<T>>) {
        match self.highest_version_seen.get_mut(lsa.id()) {
            Some(version_ref) => {
                if *version_ref < lsa.version() {
                    *version_ref = lsa.version();
                }
            }
            None => {
                self.highest_version_seen.insert(*lsa.id(), lsa.version());
            }
        }
    }

    pub fn check<T>(&self, lsa: &Lsa<Valid<T>>) -> Result<(), String> {
        let version = self.highest_version_seen.get(lsa.id()).unwrap();

        match lsa.version().cmp(version) {
            Ordering::Less => Err(format!(
                "LSA version {} is older than highest seen {}",
                lsa.version(),
                version
            )),
            Ordering::Equal => Ok(()),
            Ordering::Greater => panic!(),
        }
    }
}

impl Default for LsaVersionFilter {
    fn default() -> Self {
        Self::new()
    }
}
