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
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::AsyncRead,
    time::{Instant, timeout, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    dgp::{KEEPALIVE_TIMEOUT, LsaReader},
    lsa::valid::Remote,
    rib::{AdjRibIn, LsaUpdate, Originator},
};

const BATCH_TIME: Duration = Duration::from_millis(100);
const BATCH_SIZE_CUTOFF: usize = 1048576;

pub async fn reader(
    stream: impl AsyncRead + Unpin,
    name: Arc<str>,
    originator: &Originator,
    update: impl FnMut(Vec<LsaUpdate<Remote>>),
) -> Result<(), Error> {
    let mut lsa_reader = LsaReader::new(stream);

    let mut adj_rib_in = AdjRibIn::new(&name, update);

    let mut updates = Vec::new();

    loop {
        debug_assert_eq!(updates.len(), 0);

        let mut total_batch_size = 0;

        match timeout(KEEPALIVE_TIMEOUT, lsa_reader.read()).await {
            Ok(Ok(None)) => {
                trace!(%name, ?originator, "received keepalive");

                continue;
            }
            Ok(Ok(Some(lsa))) => {
                let lsa_serialised_length = lsa.serialised_length();

                total_batch_size += lsa_serialised_length;

                debug!(
                    %name,
                    ?originator,
                    id = ?lsa.id(),
                    version = format_args!("{:010x?}", lsa.version()),
                    lsa_serialised_length,
                    total_batch_size,
                    "received LSA"
                );

                updates.push(lsa);
            }
            Ok(Err(err)) => {
                info!(%name, ?originator, ?err, "receive error");

                return Err(err);
            }
            Err(_) => {
                debug!(%name, ?originator, "keepalive timeout");

                return Err(Error::from(ErrorKind::TimedOut));
            }
        }

        let batch_until = Instant::now() + BATCH_TIME;

        while total_batch_size < BATCH_SIZE_CUTOFF {
            match timeout_at(batch_until, lsa_reader.read()).await {
                Ok(Ok(None)) => {
                    debug!(
                        %name,
                        ?originator,
                        total_batch_size,
                        "received end of batch marker"
                    );

                    break;
                }
                Ok(Ok(Some(lsa))) => {
                    let lsa_serialised_length = lsa.serialised_length();

                    total_batch_size += lsa_serialised_length;

                    debug!(
                        %name,
                        ?originator,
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
                        %name,
                        ?originator,
                        total_batch_size,
                        "batch read timeout"
                    );

                    break;
                }
            }
        }

        if total_batch_size >= BATCH_SIZE_CUTOFF {
            debug!(
                %name,
                ?originator,
                total_batch_size,
                "splitting up oversized batch"
            );
        }

        adj_rib_in.update(take(&mut updates));
    }
}
