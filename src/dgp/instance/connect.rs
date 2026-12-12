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
    time::Duration,
};

use rand::Rng;
use tokio::{
    net::TcpSocket,
    time,
    time::{Sleep, timeout},
};
use tracing::debug;

use crate::{
    NodeId,
    dgp::{
        CONNECT_TIMEOUT, PORT,
        instance::{DgpInstanceState, session},
    },
};

pub async fn connect_peer(
    local_id: NodeId,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
    ifindex: u32,
    peer_id: NodeId,
    name: Arc<str>,
) -> ! {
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
            %name,
            ?remote_addr,
            ifindex,
            ?peer_id,
            "connecting"
        );

        let socket = TcpSocket::new_v6().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.set_reuseport(true).unwrap();
        socket.set_zero_linger().unwrap();
        socket.bind(local_addr).unwrap();

        match timeout(CONNECT_TIMEOUT, socket.connect(remote_addr))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Ok(stream) => {
                debug!(
                    ?local_id,
                    ?local_addr,
                    %name,
                    ?remote_addr,
                    ifindex,
                    ?peer_id,
                    "connected"
                );

                let err =
                    session(&dgp_instance_state_handle, stream, ifindex, &peer_id, &name).await;

                debug!(
                    ?local_id,
                    ?local_addr,
                    %name,
                    ?remote_addr,
                    ifindex,
                    ?peer_id,
                    ?err,
                    "connection terminating"
                );
            }
            Err(err) => {
                debug!(
                    ?local_id,
                    ?local_addr,
                    %name,
                    ?remote_addr,
                    ifindex,
                    ?peer_id,
                    ?err,
                    "connection error"
                );
            }
        }

        sleep_ms(900, 1100).await;
    }
}

fn sleep_ms(from: u64, to: u64) -> Sleep {
    let sleep_duration = rand::thread_rng().gen_range(from..=to);

    time::sleep(Duration::from_millis(sleep_duration))
}
