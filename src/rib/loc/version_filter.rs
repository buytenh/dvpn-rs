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

use std::{
    cmp::Ordering,
    collections::{HashMap, hash_map::Entry},
};

use tracing::{debug, warn};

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
        match self.highest_version_seen.entry(*lsa.id()) {
            Entry::Occupied(mut entry) => {
                if *entry.get() < lsa.version() {
                    let old_version = entry.insert(lsa.version());

                    debug!(
                        node_id = ?lsa.id(),
                        old_version = format_args!("{:#018x}", old_version),
                        version = format_args!("{:#018x}", lsa.version()),
                        "updating highest LSA version seen"
                    );
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(lsa.version());

                debug!(
                    node_id = ?lsa.id(),
                    version = format_args!("{:#018x}", lsa.version()),
                    "updating highest LSA version seen"
                );
            }
        }
    }

    pub fn check<T>(&self, lsa: &Lsa<Valid<T>>) -> Result<(), String> {
        let version = self.highest_version_seen.get(lsa.id()).unwrap();

        match lsa.version().cmp(version) {
            Ordering::Less => {
                warn!(
                    seen_version = format_args!("{:#018x}", version),
                    lsa_version = format_args!("{:#018x}", lsa.version()),
                    "rejecting older LSA"
                );

                Err(format!(
                    "LSA version {} is older than highest seen {}",
                    lsa.version(),
                    version
                ))
            }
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
