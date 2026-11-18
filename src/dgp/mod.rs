/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024 Lennert Buytenhek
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

mod connect;
mod connect_monitor;
mod listen;
mod lsa_reader;
mod monitor;
mod reader;
mod reader_writer;
mod task;
mod writer;

use std::time::Duration;

pub use connect::connect_peer;
pub use connect_monitor::connect_monitor;
pub use listen::listen_peer;
pub use lsa_reader::LsaReader;
pub use monitor::monitor;
pub use reader::reader;
pub use reader_writer::reader_writer;
pub use task::{DgpTask, DirectPeerGuard};
pub use writer::writer;

pub const LSA_MAX_SIZE: usize = 65536;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const PORT: u16 = 173;

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
