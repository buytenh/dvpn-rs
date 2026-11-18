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
    net::{IpAddr, SocketAddr, SocketAddrV6},
    time::Duration,
};

use rand::Rng;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time,
    time::{Sleep, timeout},
};
use tracing::debug;

use crate::{
    NodeId, dgp,
    dgp::{CONNECT_TIMEOUT, KEEPALIVE_INTERVAL, PORT, reader_writer},
    lsa::valid::Remote,
    rib::{LocRibHandle, LsaUpdate},
};

pub async fn connect_peer(
    local_id: &NodeId,
    name: &str,
    peer_id: &NodeId,
    ifindex: u32,
    loc_rib_handle: &LocRibHandle,
) -> Result<(), Error> {
    let local_addr = SocketAddr::V6(SocketAddrV6::new(
        local_id.to_link_local(),
        PORT,
        0,
        ifindex,
    ));

    let remote_addr = SocketAddr::V6(SocketAddrV6::new(peer_id.to_link_local(), PORT, 0, ifindex));

    loop {
        debug!(
            ?local_id,
            ?local_addr,
            name,
            ?remote_addr,
            ?peer_id,
            "connecting"
        );

        let socket = TcpSocket::new_v6()?;
        socket.bind(local_addr)?;

        match timeout(CONNECT_TIMEOUT, socket.connect(remote_addr))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Ok(stream) => {
                debug!(
                    ?local_id,
                    ?local_addr,
                    name,
                    ?remote_addr,
                    ?peer_id,
                    "connected"
                );

                let err = reader_writer(stream, name, peer_id, loc_rib_handle).await;

                debug!(
                    ?local_id,
                    ?local_addr,
                    name,
                    ?remote_addr,
                    ?peer_id,
                    ?err,
                    "connection terminating"
                );
            }
            Err(err) => {
                debug!(
                    ?local_id,
                    ?local_addr,
                    name,
                    ?remote_addr,
                    ?peer_id,
                    ?err,
                    "connection error"
                );
            }
        }

        sleep_ms(900, 1100).await;
    }
}

pub async fn connect_monitor<F>(peer_id: &NodeId, mut update: F)
where
    F: FnMut(Vec<LsaUpdate<Remote>>),
{
    let remote_addr = SocketAddr::new(IpAddr::V6(peer_id.to_orchid()), PORT);

    loop {
        debug!(?remote_addr, ?peer_id, "connecting");

        match timeout(CONNECT_TIMEOUT, TcpStream::connect(remote_addr))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Ok(mut stream) => {
                debug!(?remote_addr, ?peer_id, "connected");

                let (mut read_half, mut write_half) = stream.split();

                let reader = dgp::reader(&mut read_half, "monitor", peer_id, &mut update);

                let writer = writer_dummy(&mut write_half);

                let err = tokio::select! {
                    ret = reader => { ret },
                    ret = writer => { ret },
                };

                debug!(?remote_addr, ?peer_id, ?err, "connection terminating");
            }
            Err(err) => {
                debug!(?remote_addr, ?peer_id, ?err, "connection error");
            }
        }

        sleep_ms(900, 1100).await;
    }
}

async fn writer_dummy<T>(stream: &mut T) -> Result<(), Error>
where
    T: AsyncWrite + Unpin,
{
    loop {
        stream.write_all(&[0]).await?;

        time::sleep(KEEPALIVE_INTERVAL).await;
    }
}

fn sleep_ms(from: u64, to: u64) -> Sleep {
    let sleep_duration = rand::thread_rng().gen_range(from..=to);

    time::sleep(Duration::from_millis(sleep_duration))
}
