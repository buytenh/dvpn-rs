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

use std::{collections::BTreeMap, mem::take, sync::Arc};

use tracing::info;

use crate::{
    NodeId,
    lsa::{Invalid, Lsa, Unverified, Valid, valid::Remote},
};

#[derive(Debug)]
pub struct AdjRibIn<'a, F>
where
    F: FnMut(Vec<AdjRibInUpdate>),
{
    // For debug messages.
    instance_name: String,
    // Reject received LSAs for this node ID as AdjRibInLsa::Local(_).
    local_id: Option<&'a NodeId>,
    update: F,

    lsas: BTreeMap<NodeId, AdjRibInLsa>,
}

#[derive(Debug)]
enum AdjRibInLsa {
    ValidRemote(Arc<Lsa<Valid<Remote>>>),

    // TODO: Remove the allow() directive at some point
    #[allow(unused)]
    Local(Lsa<Unverified>),

    // TODO: Remove the allow() directive at some point
    #[allow(unused)]
    InvalidRemote(Lsa<Invalid>),
}

pub struct AdjRibInUpdate {
    pub old_lsa: Option<Arc<Lsa<Valid<Remote>>>>,
    pub new_lsa: Option<Arc<Lsa<Valid<Remote>>>>,
}

impl<'a, F> AdjRibIn<'a, F>
where
    F: FnMut(Vec<AdjRibInUpdate>),
{
    pub fn new(instance_name: String, local_id: Option<&'a NodeId>, update: F) -> AdjRibIn<'a, F> {
        AdjRibIn {
            instance_name,
            local_id,
            update,

            lsas: BTreeMap::new(),
        }
    }

    pub fn update(&mut self, lsas: Vec<Lsa<Unverified>>) {
        let mut updates = Vec::<AdjRibInUpdate>::new();

        for lsa in lsas {
            self.update_single(&mut updates, lsa);
        }

        if !updates.is_empty() {
            (self.update)(updates);
        }
    }

    fn update_single(&mut self, updates: &mut Vec<AdjRibInUpdate>, lsa: Lsa<Unverified>) {
        if !lsa.is_withdrawal() {
            if let Some(local_id) = self.local_id
                && *local_id == *lsa.id()
            {
                info!(
                    instance_name = self.instance_name,
                    ?local_id,
                    id = ?lsa.id(),
                    ?lsa,
                    "rejecting local node LSA received from peer"
                );
                self.lsas.insert(*lsa.id(), AdjRibInLsa::Local(lsa));
                return;
            }

            match lsa.validate() {
                Err(lsa) => {
                    info!(
                        instance_name = self.instance_name,
                        local_id = ?self.local_id,
                        id = ?lsa.id(),
                        first_validation_error = lsa.first_validation_error(),
                        ?lsa,
                        "rejecting invalid received LSA"
                    );

                    if let Some(old_lsa) =
                        Self::if_valid(self.lsas.insert(*lsa.id(), AdjRibInLsa::InvalidRemote(lsa)))
                    {
                        updates.push(AdjRibInUpdate {
                            old_lsa: Some(old_lsa),
                            new_lsa: None,
                        });
                    }
                }
                Ok(lsa) => {
                    let lsa = Arc::new(lsa);

                    let old_lsa = self
                        .lsas
                        .insert(*lsa.id(), AdjRibInLsa::ValidRemote(lsa.clone()));

                    updates.push(AdjRibInUpdate {
                        old_lsa: Self::if_valid(old_lsa),
                        new_lsa: Some(lsa),
                    });
                }
            }
        } else if let Some(old_lsa) = self.lsas.remove(lsa.id()) {
            if let Some(old_lsa) = Self::if_valid(Some(old_lsa)) {
                updates.push(AdjRibInUpdate {
                    old_lsa: Some(old_lsa),
                    new_lsa: None,
                });
            }
        } else {
            info!(
                instance_name = self.instance_name,
                local_id = ?self.local_id,
                id = ?lsa.id(),
                "received spurious LSA deletion"
            );
        }
    }

    fn truncate(&mut self) {
        let mut updates = Vec::<AdjRibInUpdate>::new();

        for lsa in take(&mut self.lsas).into_values() {
            if let Some(lsa) = Self::if_valid(Some(lsa)) {
                updates.push(AdjRibInUpdate {
                    old_lsa: Some(lsa),
                    new_lsa: None,
                });
            }
        }

        if !updates.is_empty() {
            (self.update)(updates);
        }
    }

    fn if_valid(lsa: Option<AdjRibInLsa>) -> Option<Arc<Lsa<Valid<Remote>>>> {
        if let Some(AdjRibInLsa::ValidRemote(lsa)) = lsa {
            Some(lsa)
        } else {
            None
        }
    }
}

impl<'a, F> Drop for AdjRibIn<'a, F>
where
    F: FnMut(Vec<AdjRibInUpdate>),
{
    fn drop(&mut self) {
        self.truncate();
    }
}

impl AdjRibInUpdate {
    pub fn node_id(&self) -> &NodeId {
        if let Some(old_lsa) = self.old_lsa.as_ref() {
            old_lsa.id()
        } else {
            self.new_lsa.as_ref().unwrap().id()
        }
    }
}
