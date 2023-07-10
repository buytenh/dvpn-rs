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

use std::{io::Error, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time,
    time::{Instant, timeout_at},
};

use crate::{
    NodeId,
    dgp::KEEPALIVE_INTERVAL,
    lsa::{Lsa, Valid, serialise_withdrawal_into, valid::Rib},
    rib::LocRibHandle,
};

pub async fn writer<T>(
    stream: &mut T,
    peer_id: Option<&NodeId>,
    loc_rib_handle: &LocRibHandle,
) -> Result<(), Error>
where
    T: AsyncWrite + Unpin,
{
    let (mut rx, update_set) = loc_rib_handle.subscribe_updates();

    let mut send_keepalive_at = Instant::now() + Duration::from_millis(10);

    loop {
        let keepalive_timer_expired = timeout_at(send_keepalive_at, rx.changed()).await.is_err();

        let mut update_packet = Vec::<u8>::new();

        if !keepalive_timer_expired {
            let mut update_set = update_set.lock().unwrap();

            while let Some(update) = update_set.pop_first() {
                if let Some(lsa) = map_lsa(update.new_lsa, peer_id) {
                    lsa.serialise_into(&mut update_packet);
                } else if let Some(lsa) = map_lsa(update.old_lsa, peer_id) {
                    serialise_withdrawal_into(&mut update_packet, lsa.id());
                }
            }
        }

        if keepalive_timer_expired || !update_packet.is_empty() {
            update_packet.push(0);
            stream.write_all(&update_packet[..]).await?;

            send_keepalive_at = Instant::now() + KEEPALIVE_INTERVAL;
        }
    }
}

fn map_lsa(
    lsa: Option<Arc<Lsa<Valid<Rib>>>>,
    peer_id: Option<&NodeId>,
) -> Option<Arc<Lsa<Valid<Rib>>>> {
    match peer_id {
        None => lsa,
        Some(peer_id) => {
            if let Some(lsa_ref) = lsa.as_ref()
                && !lsa_ref.adv_path_contains(peer_id)
            {
                lsa
            } else {
                None
            }
        }
    }
}

pub async fn writer_dummy<T>(stream: &mut T) -> Result<(), Error>
where
    T: AsyncWrite + Unpin,
{
    loop {
        stream.write_all(&[0]).await?;

        time::sleep(KEEPALIVE_INTERVAL).await;
    }
}
