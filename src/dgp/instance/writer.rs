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
    io::{Error, ErrorKind},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use tracing::{debug, warn};

use crate::{
    NodeId,
    dgp::{KEEPALIVE_INTERVAL, LSA_MAX_SIZE, instance::DgpInstanceState},
    lsa::{Lsa, Valid, serialise_withdrawal_into, valid::Rib},
};

const DAMPEN_TIME: Duration = Duration::from_millis(10);

pub async fn writer(
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    mut stream: impl AsyncWrite + Unpin,
    name: &str,
    peer_id: Option<&NodeId>,
) -> Result<(), Error> {
    let (mut rx, update_set) = dgp_instance_state_handle
        .lock()
        .unwrap()
        .loc_rib
        .subscribe_updates(&format!("DGP-writer({})", name));

    let mut send_keepalive_at = Instant::now() + Duration::from_millis(10);

    loop {
        let mut update_packet = Vec::new();

        let send_packet = match timeout_at(send_keepalive_at, rx.changed()).await {
            Ok(ret) => {
                ret.map_err(|_| Error::from(ErrorKind::UnexpectedEof))?;

                let dampen_until = (Instant::now() + DAMPEN_TIME).min(send_keepalive_at);

                debug!(
                    name,
                    ?peer_id,
                    wait = ?dampen_until.duration_since(Instant::now()),
                    "entering dampening period"
                );

                while let Ok(ret) = timeout_at(dampen_until, rx.changed()).await {
                    ret.map_err(|_| Error::from(ErrorKind::UnexpectedEof))?;
                }

                debug!(name, ?peer_id, "dampening period over");

                let mut update_set = update_set.lock().unwrap();

                while let Some(update) = update_set.pop_first() {
                    let old_lsa = map_lsa(update.old_lsa(), peer_id);

                    if let Some(lsa) = map_lsa(update.new_lsa(), peer_id) {
                        if let Some(old_lsa) = old_lsa
                            && lsa.is_same(old_lsa)
                        {
                            // Same contents as old LSA, don't send update
                        } else {
                            lsa.serialise_into(&mut update_packet);
                        }
                    } else if let Some(lsa) = old_lsa {
                        serialise_withdrawal_into(&mut update_packet, lsa.id());
                    }
                }

                !update_packet.is_empty() || (Instant::now() >= send_keepalive_at)
            }
            Err(_) => true,
        };

        if send_packet {
            update_packet.push(0);
            stream.write_all(&update_packet[..]).await?;

            send_keepalive_at = Instant::now() + KEEPALIVE_INTERVAL;
        }
    }
}

fn map_lsa<'a>(
    lsa: Option<&'a Arc<Lsa<Valid<Rib>>>>,
    peer_id: Option<&NodeId>,
) -> Option<&'a Arc<Lsa<Valid<Rib>>>> {
    if let Some(lsa_ref) = lsa {
        if lsa_ref.serialised_length() > LSA_MAX_SIZE {
            warn!(?peer_id, node_id = ?lsa_ref.id(), "withholding oversized LSA");
            return None;
        }

        if let Some(peer_id) = peer_id
            && lsa_ref.adv_path().contains(peer_id)
        {
            return None;
        }
    }

    lsa
}
