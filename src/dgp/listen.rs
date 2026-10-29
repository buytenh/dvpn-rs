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
    io::Error,
    net::{SocketAddr, SocketAddrV6},
    pin::pin,
};

use async_stream::stream;
use futures::StreamExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::{NodeId, dgp, dgp::PORT, rib::LocRibHandle};

pub async fn listen_peer(
    local_id: &NodeId,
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

    let listening_socket = TcpListener::bind(local_addr).await?;

    let expected_remote_addr =
        SocketAddr::V6(SocketAddrV6::new(peer_id.to_link_local(), PORT, 0, ifindex));

    let mut incoming_connections = pin!(stream! {
        loop {
            let (stream, remote_addr) = listening_socket.accept().await?;

            if remote_addr != expected_remote_addr {
                info!(
                    ?local_id,
                    ?local_addr,
                    ifindex,
                    ?peer_id,
                    ?expected_remote_addr,
                    ?remote_addr,
                    "rejecting connection from unexpected peer address"
                );
                continue;
            }

            yield Ok::<(TcpStream, SocketAddr), Error>((stream, remote_addr));
        }
    });

    debug!(
        ?local_id,
        ?local_addr,
        ifindex,
        ?peer_id,
        ?expected_remote_addr,
        "listening for connections"
    );

    let mut new_connection = None;

    loop {
        let (mut stream, remote_addr) = match new_connection.take() {
            None => incoming_connections.next().await.unwrap()?,
            Some(new_connection) => new_connection,
        };

        debug!(
            ?local_id,
            ?local_addr,
            ifindex,
            ?peer_id,
            ?remote_addr,
            "accepted connection from peer"
        );

        let (mut read_half, mut write_half) = stream.split();

        let reader = dgp::reader(&mut read_half, Some(local_id), peer_id, |updates| {
            loc_rib_handle.update_remote(peer_id, updates);
        });

        let writer = dgp::writer(&mut write_half, Some(peer_id), loc_rib_handle);

        let err = tokio::select! {
            ret = incoming_connections.next() => {
                new_connection = Some(ret.unwrap()?);

                Err(Error::other("replaced by new incoming connection"))
            },
            ret = reader => { ret },
            ret = writer => { ret },
        };

        debug!(
            ?local_id,
            ?local_addr,
            ifindex,
            ?peer_id,
            ?remote_addr,
            ?err,
            "connection terminating"
        );
    }
}
