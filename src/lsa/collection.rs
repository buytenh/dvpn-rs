/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024, 2026 Lennert Buytenhek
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

use std::sync::Arc;

use crate::{
    NodeId,
    lsa::{Lsa, Valid},
};

pub trait LsaCollection {
    type T;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<Self::T>>>>;

    fn lsa_name(&self, node_id: &NodeId) -> String {
        if let Some(lsa) = self.best_lsa(node_id)
            && let Some(node_name) = lsa.node_name()
        {
            node_name.to_owned()
        } else {
            format!("{}", node_id)
        }
    }

    fn lsa_name_base32(&self, node_id: &NodeId) -> String {
        if let Some(lsa) = self.best_lsa(node_id)
            && let Some(node_name) = lsa.node_name()
        {
            node_name.to_owned()
        } else {
            format!("{:#}", node_id)
        }
    }
}
