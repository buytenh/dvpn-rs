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
    sync::{Arc, Mutex},
};

use async_stream::stream;
use futures::StreamExt;
use tokio::net::TcpSocket;
use tracing::{debug, info};

use crate::{
    NodeId,
    dgp::{
        PORT,
        instance::{DgpInstanceState, session},
    },
    rib::Originator,
};

pub async fn listen_peer(
    local_id: NodeId,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
    ifindex: u32,
    peer_id: NodeId,
    name: Arc<str>,
) -> ! {
    let listening_socket = TcpSocket::new_v6().unwrap();

    let local_addr = SocketAddr::V6(SocketAddrV6::new(
        local_id.to_link_local(),
        PORT,
        0,
        ifindex,
    ));

    listening_socket.set_reuseaddr(true).unwrap();
    listening_socket.set_reuseport(true).unwrap();
    listening_socket.set_zero_linger().unwrap();
    listening_socket.bind(local_addr).unwrap();

    let listening_socket = listening_socket.listen(1024).unwrap();

    let name = &name;

    let expected_remote_addr =
        SocketAddr::V6(SocketAddrV6::new(peer_id.to_link_local(), PORT, 0, ifindex));

    let originator = Originator::new(ifindex, &peer_id);

    debug!(
        ?local_id,
        %name,
        ?local_addr,
        ifindex,
        ?originator,
        ?expected_remote_addr,
        "listening for connections"
    );

    let mut incoming_connections = pin!(stream! {
        loop {
            // Should gracefully handle ECONNABORTED on non-Linux platforms
            let (stream, remote_addr) = listening_socket.accept().await.unwrap();

            if remote_addr != expected_remote_addr {
                info!(
                    ?local_id,
                    %name,
                    ?local_addr,
                    ifindex,
                    ?originator,
                    ?expected_remote_addr,
                    ?remote_addr,
                    "rejecting connection from unexpected peer address"
                );
                continue;
            }

            yield (stream, remote_addr);
        }
    });

    let mut new_connection = None;

    loop {
        let (stream, remote_addr) = match new_connection.take() {
            None => incoming_connections.next().await.unwrap(),
            Some(new_connection) => new_connection,
        };

        debug!(
            ?local_id,
            %name,
            ?local_addr,
            ifindex,
            ?originator,
            ?remote_addr,
            "accepted connection from peer"
        );

        let session = session(&dgp_instance_state_handle, stream, name, &originator);

        let err = tokio::select! {
            ret = incoming_connections.next() => {
                new_connection = Some(ret.unwrap());

                Err(Error::other("replaced by new incoming connection"))
            },
            ret = session => { ret },
        };

        debug!(
            ?local_id,
            %name,
            ?local_addr,
            ifindex,
            ?originator,
            ?remote_addr,
            ?err,
            "connection terminating"
        );
    }
}
