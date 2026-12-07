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

mod alpn;
mod arc_tcp_stream;
mod bridge_tun;
mod bridge_tun_v1;
mod bridge_tun_v2;
mod cert_verify;
mod connect;
mod key_update;
mod listen;
mod mtu;
mod rtt;

pub use alpn::ALPN_PROTOCOLS;
pub use arc_tcp_stream::ArcTcpStream;
pub use bridge_tun::bridge_tun;
pub use bridge_tun_v1::bridge_tun_v1;
pub use bridge_tun_v2::bridge_tun_v2;
pub use cert_verify::{key_ids, verify_callback};
pub use connect::connect;
pub use listen::listen;
pub use mtu::tconn_mtu;
pub use rtt::rtt_monitor;

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
