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
    net::{SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex},
};

use futures::StreamExt;
use socket2::{Domain, Socket, Type};
use tokio::{
    io::AsyncRead,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tracing::debug;

use crate::{
    FuturePool, NodeId, dgp,
    dgp::{
        KEEPALIVE_TIMEOUT, LsaReader,
        instance::{DgpInstanceState, writer},
    },
};

pub async fn monitor(local_id: &NodeId, dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>) {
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
                match ret {
                    Ok((stream, remote_addr)) => {
                        debug!(
                            ?local_id,
                            ?listening_addr,
                            ?remote_addr,
                            "new DGP monitor connection"
                        );

                        monitor_connections.push(monitor_connection(
                            local_id,
                            dgp_instance_state_handle,
                            &listening_addr,
                            remote_addr,
                            stream,
                        ));
                    },
                    Err(err) => {
                        debug!(
                            ?local_id,
                            ?listening_addr,
                            ?err,
                            "error accepting DGP monitor connection"
                        );
                    }
                }
            },
            _ = monitor_connections.next() => {},
        }
    }
}

async fn monitor_connection(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    listening_addr: &SocketAddr,
    remote_addr: SocketAddr,
    mut stream: TcpStream,
) {
    let name = format!("monitor:{}", remote_addr);

    let (mut read_half, mut write_half) = stream.split();

    let err = tokio::select! {
        ret = reader_dummy(&mut read_half) => { ret },
        ret = writer(dgp_instance_state_handle, &mut write_half, &name, None) => { ret },
    };

    debug!(
        ?local_id,
        ?listening_addr,
        ?remote_addr,
        ?err,
        "DGP monitor connection terminating",
    );
}

async fn reader_dummy<T>(stream: T) -> Result<(), Error>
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
