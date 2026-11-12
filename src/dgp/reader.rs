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

use std::{
    io::{Error, ErrorKind},
    mem::take,
    time::Duration,
};

use tokio::{
    io::AsyncRead,
    time::{Instant, timeout, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    NodeId,
    dgp::{KEEPALIVE_TIMEOUT, LsaReader},
    lsa::valid::Remote,
    rib::{AdjRibIn, LsaUpdate},
};

const BATCH_TIME: Duration = Duration::from_millis(100);
const BATCH_SIZE_CUTOFF: usize = 1048576;

pub async fn reader<T, F>(
    stream: &mut T,
    local_id: Option<&NodeId>,
    name: Option<&str>,
    peer_id: &NodeId,
    update: F,
) -> Result<(), Error>
where
    T: AsyncRead + Unpin,
    F: FnMut(Vec<LsaUpdate<Remote>>),
{
    let mut lsa_reader = LsaReader::new(stream);

    let mut adj_rib_in = AdjRibIn::new(
        name.map(|name| name.to_string())
            .unwrap_or_else(|| format!("{}", peer_id)),
        local_id,
        update,
    );

    let mut updates = Vec::new();

    loop {
        debug_assert_eq!(updates.len(), 0);

        let mut total_batch_size = 0;

        match timeout(KEEPALIVE_TIMEOUT, lsa_reader.read()).await {
            Ok(Ok(None)) => {
                trace!(?local_id, name, ?peer_id, "received keepalive");

                continue;
            }
            Ok(Ok(Some(lsa))) => {
                let lsa_serialised_length = lsa.serialised_length();

                total_batch_size += lsa_serialised_length;

                debug!(
                    ?local_id,
                    name,
                    ?peer_id,
                    id = ?lsa.id(),
                    version = format_args!("{:010x?}", lsa.version()),
                    lsa_serialised_length,
                    total_batch_size,
                    "received LSA"
                );

                updates.push(lsa);
            }
            Ok(Err(err)) => {
                info!(?local_id, name, ?peer_id, ?err, "receive error");

                return Err(err);
            }
            Err(_) => {
                debug!(?local_id, name, ?peer_id, "keepalive timeout");

                return Err(Error::from(ErrorKind::TimedOut));
            }
        }

        let batch_until = Instant::now() + BATCH_TIME;

        while total_batch_size < BATCH_SIZE_CUTOFF {
            match timeout_at(batch_until, lsa_reader.read()).await {
                Ok(Ok(None)) => {
                    debug!(
                        ?local_id,
                        name,
                        ?peer_id,
                        total_batch_size,
                        "received end of batch marker"
                    );

                    break;
                }
                Ok(Ok(Some(lsa))) => {
                    let lsa_serialised_length = lsa.serialised_length();

                    total_batch_size += lsa_serialised_length;

                    debug!(
                        ?local_id,
                        name,
                        ?peer_id,
                        id = ?lsa.id(),
                        version = format_args!("{:010x?}", lsa.version()),
                        lsa_serialised_length,
                        total_batch_size,
                        "received follow-up LSA"
                    );

                    updates.push(lsa);

                    continue;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    info!(
                        ?local_id,
                        name,
                        ?peer_id,
                        total_batch_size,
                        "batch read timeout"
                    );

                    break;
                }
            }
        }

        if total_batch_size >= BATCH_SIZE_CUTOFF {
            debug!(
                ?local_id,
                name,
                ?peer_id,
                total_batch_size,
                "splitting up oversized batch"
            );
        }

        adj_rib_in.update(take(&mut updates));
    }
}

pub async fn reader_dummy<T>(stream: &mut T) -> Result<(), Error>
where
    T: AsyncRead + Unpin,
{
    let mut lsa_reader = LsaReader::new(stream);

    loop {
        timeout(KEEPALIVE_TIMEOUT, lsa_reader.read())
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))?;
    }
}
