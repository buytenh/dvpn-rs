/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023 Lennert Buytenhek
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

#![feature(coroutines)]
#![feature(gethostname)]
#![feature(ip_as_octets)]
#![feature(iter_from_coroutine)]
#![feature(thread_sleep_until)]
#![feature(yield_expr)]

pub mod addr_cloak;
pub mod base64url;
pub mod cert;
mod config;
mod default_subnet_info;
pub mod dgp;
pub mod dns;
mod future_pool;
mod graph;
pub mod itf;
pub mod lsa;
mod minheap;
pub mod nodeid;
mod peer_type;
pub mod rib;
mod set_thread_name;
mod split_local;
pub mod task_set;
mod tbf;
pub mod tconn;
mod threaded_spawn;
pub mod tun;

pub use config::{Config, ConfigListenEntries, ConfigPeerType};
pub use default_subnet_info::default_subnet_info_monitor;
pub use future_pool::FuturePool;
pub use graph::{dijkstra, find_reachable_nodes};
pub use minheap::MinHeap;
pub use nodeid::{NODE_ID_LEN, NodeId};
pub use peer_type::PeerType;
pub use set_thread_name::set_thread_name;
pub use split_local::split_local;
pub use task_set::{AbortHandle, TaskSet, TaskSetHandle};
pub use tbf::Tbf;
pub use threaded_spawn::threaded_spawn;
