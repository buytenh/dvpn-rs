/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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

use std::{io::Error, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};
use tokio_tun::Tun;

use crate::{
    rib::IngressFilter,
    tconn::{alpn::TconnProtocol, bridge_tun_v1, bridge_tun_v2, key_update::KeyUpdate},
};

pub async fn bridge_tun(
    stream: impl AsyncRead + AsyncWrite + KeyUpdate + Unpin,
    tun: &Tun,
    tconn_protocol: TconnProtocol,
    ingress_filter_rx: watch::Receiver<Arc<IngressFilter>>,
) -> Result<(), Error> {
    match tconn_protocol {
        TconnProtocol::V1 => bridge_tun_v1(stream, tun, ingress_filter_rx).await,
        TconnProtocol::V2 => bridge_tun_v2(stream, tun, ingress_filter_rx).await,
    }
}
