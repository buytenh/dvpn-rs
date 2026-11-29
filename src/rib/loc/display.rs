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

use std::{
    fmt::{Display, Formatter},
    time::Instant,
};

use crate::{
    NodeId,
    lsa::LsaCollection,
    rib::loc::{LocRib, LocRibLsa, LocRibSubscriber},
};

impl Display for LocRib {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        let now = Instant::now();

        writeln!(
            f,
            "=== LOC-RIB dump for {} ===",
            self.lsa_name_or_base32hex(&self.local_id)
        )?;

        for (node_id, lsa_set) in &self.lsa_sets {
            writeln!(f, "{}", lsa_name_with_fingerprint(self, node_id))?;

            let mut lsas = lsa_set.lsas.heap().to_vec();
            lsas.sort();

            if let Some(best_lsa) = lsas.first()
                && best_lsa.0.version() >= lsa_set.highest_version_seen
            {
                // do nothing
            } else {
                writeln!(
                    f,
                    "{:16x?} highest version seen                []",
                    lsa_set.highest_version_seen
                )?;
            }

            for (lsa, _peer_id) in lsas.into_iter() {
                let lsa_version = lsa.version();

                match lsa {
                    LocRibLsa::Valid(lsa, insertion_time) => {
                        writeln!(
                            f,
                            "{:16x?} {:35} [{}]",
                            lsa_version,
                            format!("received {:?} ago", now.duration_since(insertion_time)),
                            format_adv_path(self, lsa.adv_path()),
                        )?;
                    }
                    LocRibLsa::Invalid(lsa, first_validation_error) => {
                        writeln!(
                            f,
                            "{:16x?} REJECTED: {}",
                            lsa_version, first_validation_error
                        )?;
                        writeln!(
                            f,
                            "                                                     [{}]",
                            format_adv_path(self, lsa.adv_path())
                        )?;
                    }
                }
            }
        }

        writeln!(f, "subscribers:")?;

        for loc_rib_subscriber in &self.subscribers {
            match loc_rib_subscriber {
                LocRibSubscriber::Notification(name, _tx) => {
                    writeln!(f, "    [notifications only: \"{}\"]", name)?;
                }
                LocRibSubscriber::UpdateSet(_tx, update_set) => {
                    writeln!(f, "    {:?}", update_set.lock().unwrap())?;
                }
            }
        }

        write!(f, "=== LOC-RIB dump end ===")?;

        Ok(())
    }
}

fn lsa_name_with_fingerprint(lsa_collection: &impl LsaCollection, node_id: &NodeId) -> String {
    if let Some(lsa) = lsa_collection.best_lsa(node_id)
        && let Some(node_name) = lsa.node_name()
    {
        format!("{} {}", node_id, node_name)
    } else {
        format!("{}", node_id)
    }
}

fn format_adv_path(lsa_collection: &impl LsaCollection, adv_path: &[NodeId]) -> String {
    adv_path
        .iter()
        .map(|node_id| lsa_collection.lsa_name_or_base32hex(node_id))
        .collect::<Vec<String>>()
        .join(" ")
}
