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

use std::{borrow::Cow, sync::Arc, time::Instant};

use tracing::{debug, info, warn};

use crate::{
    NODE_ID_LEN, NodeId,
    dgp::LSA_MAX_SIZE,
    lsa::{
        Lsa, Valid,
        valid::{Remote, Rib},
    },
    rib::{
        LocRib, LsaUpdate,
        loc::{LocRibLsa, LocRibLsaSet, LocRibSubscriber, Originator},
    },
};

impl LocRib {
    pub fn update_local_lsa(&mut self, lsa: Lsa<Valid<Rib>>) {
        let local_id = self.local_id;

        assert_eq!(*lsa.id(), local_id);

        let mut updates_out = Vec::new();

        self.lsa_insert(
            &mut updates_out,
            &Originator::new(0, &local_id),
            LocRibLsa::Valid(Arc::new(lsa), Instant::now()),
        );

        self.broadcast(updates_out);
    }

    pub fn update_remote(&mut self, originator: &Originator, updates_in: Vec<LsaUpdate<Remote>>) {
        let mut updates_out = Vec::new();

        for update in updates_in {
            let (old_lsa, new_lsa) = update.split();

            if let Some(lsa) = new_lsa {
                match self.check_remote_valid(originator, &lsa) {
                    Ok(()) => {
                        self.lsa_insert(
                            &mut updates_out,
                            originator,
                            LocRibLsa::Valid(
                                Arc::new((*lsa).clone().rib(&self.local_id)),
                                Instant::now(),
                            ),
                        );
                    }
                    Err(reject_reason) => {
                        info!(
                            local_id = ?self.local_id,
                            ?originator,
                            node_id = ?lsa.id(),
                            reject_reason = &*reject_reason,
                            "received invalid LSA from peer"
                        );

                        self.lsa_insert(
                            &mut updates_out,
                            originator,
                            LocRibLsa::Invalid(lsa, reject_reason),
                        );
                    }
                }
            } else if let Some(lsa) = old_lsa {
                self.lsa_delete(&mut updates_out, originator, lsa.id());
            }
        }

        self.broadcast(updates_out);
    }

    fn check_remote_valid(
        &self,
        originator: &Originator,
        lsa: &Lsa<Valid<Remote>>,
    ) -> Result<(), Cow<'static, str>> {
        if self.local_id == *lsa.id() {
            return Err("LSA is for local node".into());
        }

        let adv_path = lsa.adv_path();

        if !adv_path.ends_with(&[*lsa.id()]) {
            return Err("LSA ADV_PATH doesn't start with node ID".into());
        }

        if adv_path.contains(&self.local_id) {
            return Err(format!("LSA ADV_PATH contains local node ID {}", self.local_id).into());
        }

        if !adv_path.starts_with(&[*originator.peer_id()]) {
            return Err(format!(
                "LSA received from {} but ADV_PATH ends with {}",
                originator, adv_path[0]
            )
            .into());
        }

        // Account for 2 extra bytes because increasing the ADV_PATH length could grow both
        // the attribute length field and the total LSA length field by one byte each.
        if lsa.serialised_length() + 2 + NODE_ID_LEN > LSA_MAX_SIZE {
            return Err("LSA would be made oversized by ADV_PATH prepending".into());
        }

        Ok(())
    }

    fn lsa_insert(
        &mut self,
        updates_out: &mut Vec<LsaUpdate<Rib>>,
        originator: &Originator,
        lsa: LocRibLsa,
    ) {
        let node_id = *lsa.id();

        self.lsa_op(updates_out, &node_id, |lsa_set| {
            if lsa_set.highest_version_seen < lsa.version() {
                if lsa_set.highest_version_seen != 0 {
                    debug!(
                        node_id = ?lsa.id(),
                        old_version = format_args!("{:#012x}", lsa_set.highest_version_seen),
                        version = format_args!("{:#012x}", lsa.version()),
                        "updating highest LSA version seen"
                    );
                } else {
                    debug!(
                        node_id = ?lsa.id(),
                        version = format_args!("{:#012x}", lsa.version()),
                        "updating highest LSA version seen"
                    );
                }

                lsa_set.highest_version_seen = lsa.version();
            }

            lsa_set.lsas.insert(*originator, lsa);
        });
    }

    fn lsa_delete(
        &mut self,
        updates_out: &mut Vec<LsaUpdate<Rib>>,
        originator: &Originator,
        node_id: &NodeId,
    ) {
        self.lsa_op(updates_out, node_id, |lsa_set| {
            if lsa_set.lsas.remove(originator).is_none() {
                panic!(
                    "LOC-RIB: Received spurious deletion from {} for {}",
                    originator, node_id
                );
            }
        });
    }

    fn lsa_op(
        &mut self,
        updates_out: &mut Vec<LsaUpdate<Rib>>,
        node_id: &NodeId,
        op: impl FnOnce(&mut LocRibLsaSet),
    ) {
        let node_id = *node_id;

        let lsa_set = self.lsa_sets.entry(node_id).or_default();

        let previous_best = lsa_set.best_lsa().cloned();

        op(lsa_set);

        let best = lsa_set.best_lsa();

        if let Some(previous_best) = previous_best {
            if let Some(best) = best {
                if !Arc::ptr_eq(&previous_best, best) {
                    updates_out.push(LsaUpdate::new_mod(previous_best, best).unwrap());
                }
            } else {
                updates_out.push(LsaUpdate::new_del(previous_best));
            }
        } else if let Some(best) = best {
            updates_out.push(LsaUpdate::new_add(best));
        }

        if let Some((peer_id, LocRibLsa::Valid(lsa, _insertion_time))) = lsa_set.lsas.peek_first()
            && lsa.version() < lsa_set.highest_version_seen
        {
            warn!(
                ?node_id,
                seen_version = format_args!("{:#012x}", lsa_set.highest_version_seen),
                ?peer_id,
                lsa_version = format_args!("{:#012x}", lsa.version()),
                "best LSA is stale"
            );
        }
    }

    fn broadcast(&mut self, updates_out: Vec<LsaUpdate<Rib>>) {
        if !updates_out.is_empty() {
            self.subscribers
                .retain(|loc_rib_subscriber| match loc_rib_subscriber {
                    LocRibSubscriber::Notification(_name, tx) => tx.send(()).is_ok(),
                    LocRibSubscriber::UpdateSet(tx, update_set) => {
                        {
                            let mut update_set = update_set.lock().unwrap();

                            for update in &updates_out {
                                update_set.insert(update.clone());
                            }
                        }

                        tx.send(()).is_ok()
                    }
                });
        }
    }
}
