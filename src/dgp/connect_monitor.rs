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
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use rand::Rng;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time,
    time::{Sleep, timeout},
};
use tracing::{Span, debug, field, instrument};

use crate::{
    NodeId, dgp,
    dgp::{CONNECT_TIMEOUT, KEEPALIVE_INTERVAL, PORT},
    lsa::valid::Remote,
    rib::LsaUpdate,
};

#[instrument(level = "info", skip(update), fields(remote_addr = field::Empty))]
pub async fn connect_monitor(peer_id: &NodeId, mut update: impl FnMut(Vec<LsaUpdate<Remote>>)) {
    let remote_addr = SocketAddr::new(IpAddr::V6(peer_id.to_orchid()), PORT);
    Span::current().record("remote_addr", field::debug(&remote_addr));

    loop {
        debug!("connecting");

        match timeout(CONNECT_TIMEOUT, TcpStream::connect(remote_addr))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Ok(mut stream) => {
                debug!("connected");

                let (mut read_half, mut write_half) = stream.split();

                let reader = dgp::reader(&mut read_half, &mut update);

                let writer = writer_dummy(&mut write_half);

                let err = tokio::select! {
                    ret = reader => { ret },
                    ret = writer => { ret },
                };

                debug!(?err, "connection terminating");
            }
            Err(err) => {
                debug!(?err, "connection error");
            }
        }

        sleep_ms(900, 1100).await;
    }
}

async fn writer_dummy(mut stream: impl AsyncWrite + Unpin) -> Result<(), Error> {
    loop {
        stream.write_all(&[0]).await?;

        time::sleep(KEEPALIVE_INTERVAL).await;
    }
}

fn sleep_ms(from: u64, to: u64) -> Sleep {
    let sleep_duration = rand::thread_rng().gen_range(from..=to);

    time::sleep(Duration::from_millis(sleep_duration))
}
