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

use std::sync::{Arc, Mutex};

use futures::pending;
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};
use tracing::{debug, info, instrument, trace};

use crate::{Tbf, dgp::instance::DgpInstanceState};

impl DgpInstanceState {
    pub fn schedule_local_lsa_update(&self) {
        trace!("scheduling local LSA update");

        self.local_lsa_update_tx.send(()).unwrap();
    }
}

#[instrument(level = "info", skip_all)]
pub async fn local_lsa_updater(
    mut local_lsa_update_rx: watch::Receiver<()>,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) -> ! {
    // Permit a maximum of 5 local LSA updates per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5, Instant::now());

    while local_lsa_update_rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token(Instant::now) {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling local LSA insertion into LOC-RIB"
            );

            if let Ok(Err(_)) = timeout_at(refill_moment, local_lsa_update_rx.changed()).await {
                break;
            }
        }

        {
            let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

            let local_lsa = dgp_instance_state.local_lsa.sign();

            debug!(
                version = format_args!("{:#012x}", local_lsa.version()),
                "inserting updated local LSA into LOC-RIB"
            );

            dgp_instance_state.loc_rib.update_local_lsa(local_lsa);
        }
    }

    loop {
        pending!();
    }
}
