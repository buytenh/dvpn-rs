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

use std::{collections::BTreeMap, mem::take, sync::Arc};

use tracing::info;

use crate::{
    NodeId,
    lsa::{Invalid, Lsa, Unverified, Valid, valid::Remote},
    rib::LsaUpdate,
};

#[derive(Debug)]
pub struct AdjRibIn<F>
where
    F: FnMut(Vec<LsaUpdate<Remote>>),
{
    name: Arc<str>,
    update: F,
    serialised_bytes: usize,
    lsas: BTreeMap<NodeId, AdjRibInLsa>,
}

#[derive(Debug)]
enum AdjRibInLsa {
    Valid(Arc<Lsa<Valid<Remote>>>),
    Invalid(Lsa<Invalid>),
}

const MAX_RIB_BYTES: usize = 1048576;

impl<F> AdjRibIn<F>
where
    F: FnMut(Vec<LsaUpdate<Remote>>),
{
    pub fn new(name: &Arc<str>, update: F) -> AdjRibIn<F> {
        AdjRibIn {
            name: name.clone(),
            update,
            serialised_bytes: 0,
            lsas: BTreeMap::new(),
        }
    }

    pub fn update(&mut self, lsas: Vec<Lsa<Unverified>>) {
        let mut updates = Vec::<LsaUpdate<Remote>>::new();

        for lsa in lsas {
            self.update_single(&mut updates, lsa);
        }

        if !updates.is_empty() {
            (self.update)(updates);
        }
    }

    fn update_single(&mut self, updates: &mut Vec<LsaUpdate<Remote>>, lsa: Lsa<Unverified>) {
        if !lsa.is_withdrawal() {
            if self.serialised_bytes + lsa.serialised_length() > MAX_RIB_BYTES {
                info!(
                    name = %self.name,
                    self.serialised_bytes,
                    id = ?lsa.id(),
                    ?lsa,
                    "dropping received LSA due to RIB size limit reached"
                );
                return;
            }

            match lsa.validate() {
                Err(lsa) => {
                    info!(
                        name = %self.name,
                        id = ?lsa.id(),
                        first_validation_error = lsa.first_validation_error(),
                        ?lsa,
                        "rejecting invalid received LSA"
                    );

                    if let Some(AdjRibInLsa::Valid(old_lsa)) =
                        self.insert(AdjRibInLsa::Invalid(lsa))
                    {
                        updates.push(LsaUpdate::new_del(old_lsa));
                    }
                }
                Ok(lsa) => {
                    let lsa = Arc::new(lsa);

                    if let Some(AdjRibInLsa::Valid(old_lsa)) =
                        self.insert(AdjRibInLsa::Valid(lsa.clone()))
                    {
                        updates.push(LsaUpdate::new_mod(old_lsa, lsa).unwrap());
                    } else {
                        updates.push(LsaUpdate::new_add(lsa));
                    }
                }
            }
        } else if let Some(old_lsa) = self.lsas.remove(lsa.id()) {
            self.serialised_bytes -= old_lsa.serialised_length();

            if let AdjRibInLsa::Valid(old_lsa) = old_lsa {
                updates.push(LsaUpdate::new_del(old_lsa));
            }
        } else {
            info!(
                name = %self.name,
                id = ?lsa.id(),
                "received possibly spurious LSA deletion"
            );
        }
    }

    fn insert(&mut self, lsa: AdjRibInLsa) -> Option<AdjRibInLsa> {
        self.serialised_bytes += lsa.serialised_length();

        let old_lsa = self.lsas.insert(*lsa.id(), lsa);

        if let Some(old_lsa) = &old_lsa {
            self.serialised_bytes -= old_lsa.serialised_length();
        }

        old_lsa
    }

    fn truncate(&mut self) {
        let mut updates = Vec::<LsaUpdate<Remote>>::new();

        for lsa in take(&mut self.lsas).into_values() {
            self.serialised_bytes -= lsa.serialised_length();

            if let AdjRibInLsa::Valid(lsa) = lsa {
                updates.push(LsaUpdate::new_del(lsa));
            }
        }

        debug_assert_eq!(self.serialised_bytes, 0);

        if !updates.is_empty() {
            (self.update)(updates);
        }
    }
}

impl<F> Drop for AdjRibIn<F>
where
    F: FnMut(Vec<LsaUpdate<Remote>>),
{
    fn drop(&mut self) {
        self.truncate();
    }
}

impl AdjRibInLsa {
    pub fn id(&self) -> &NodeId {
        match self {
            AdjRibInLsa::Valid(lsa) => lsa.id(),
            AdjRibInLsa::Invalid(lsa) => lsa.id(),
        }
    }

    pub fn serialised_length(&self) -> usize {
        match self {
            AdjRibInLsa::Valid(lsa) => lsa.serialised_length(),
            AdjRibInLsa::Invalid(lsa) => lsa.serialised_length(),
        }
    }
}
