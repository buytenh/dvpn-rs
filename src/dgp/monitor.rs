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

use std::net::{SocketAddr, SocketAddrV6};

use futures::StreamExt;
use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tracing::debug;

use crate::{FuturePool, NodeId, dgp, rib::LocRibHandle};

pub async fn monitor(local_id: &NodeId, loc_rib_handle: &LocRibHandle) {
    let socket = Socket::new(Domain::IPV6, Type::STREAM.cloexec().nonblocking(), None).unwrap();

    let listening_addr = SocketAddr::V6(SocketAddrV6::new(local_id.to_orchid(), dgp::PORT, 0, 0));

    socket.set_freebind_v4(true).unwrap();
    socket.set_freebind_v6(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.bind(&listening_addr.into()).unwrap();
    socket.listen(1024).unwrap();

    let listener = TcpListener::from_std(socket.into()).unwrap();

    debug!(
        ?local_id,
        ?listening_addr,
        "listening for DGP monitor connections"
    );

    let mut monitor_connections = FuturePool::new();

    loop {
        tokio::select! {
            ret = listener.accept() => {
                let (stream, addr) = ret.unwrap();

                debug!(
                    ?local_id,
                    ?listening_addr,
                    ?addr,
                    "new DGP monitor connection"
                );

                monitor_connections.push(monitor_connection(stream, loc_rib_handle));
            },
            _ = monitor_connections.next() => { },
        }
    }
}

async fn monitor_connection(mut stream: TcpStream, loc_rib_handle: &LocRibHandle) {
    let (mut read_half, mut write_half) = stream.split();

    tokio::select! {
        _ = dgp::reader_dummy(&mut read_half) => { },
        _ = dgp::writer(&mut write_half, None, loc_rib_handle) => { },
    }
}
