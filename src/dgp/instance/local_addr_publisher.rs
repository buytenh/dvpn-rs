/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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

use std::sync::{Arc, Mutex};

use futures::pending;
use tokio::sync::watch;
use tracing::{info, instrument};

use crate::{
    NodeId,
    addr_cloak::{cloak_addr, default_subnet_identifier},
    default_subnet_info::DefaultSubnetInfo,
    dgp::instance::DgpInstanceState,
};

#[instrument(level = "info", skip_all)]
pub async fn local_addr_publisher(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    mut default_subnet_info_rx: watch::Receiver<Option<DefaultSubnetInfo>>,
) -> ! {
    while default_subnet_info_rx.changed().await.is_ok() {
        let default_subnet_info = *default_subnet_info_rx.borrow_and_update();

        let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

        match default_subnet_info {
            None => {
                info!("withdrawing local address");

                dgp_instance_state.local_lsa.del_local_addr();
            }
            Some(default_subnet_info) => {
                let cloaked = cloak_addr(
                    local_id,
                    default_subnet_info.local_ip,
                    &default_subnet_identifier(
                        default_subnet_info.gateway_ip,
                        default_subnet_info.gateway_lladdr,
                    ),
                );

                info!(
                    default_subnet_info = format_args!("{:02x?}", default_subnet_info),
                    cloaked, "publishing local address"
                );

                dgp_instance_state.local_lsa.add_local_addr(&cloaked);
            }
        }

        dgp_instance_state.schedule_local_lsa_update();
    }

    loop {
        pending!();
    }
}
