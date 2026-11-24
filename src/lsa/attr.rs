/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024 Lennert Buytenhek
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

pub const ATTR_TYPE_ADV_PATH: u64 = 1;
pub const ATTR_TYPE_PEER: u64 = 2;
pub const ATTR_TYPE_NODE_NAME: u64 = 3;
pub const ATTR_TYPE_VERSION: u64 = 4;
pub const ATTR_TYPE_PUBKEY: u64 = 5;
pub const ATTR_TYPE_SIGNATURE: u64 = 6;
pub const ATTR_TYPE_LOCAL_ADDR: u64 = 7;

pub const PEER_ATTR_TYPE_METRIC: u64 = 1;
pub const PEER_ATTR_TYPE_FLAGS: u64 = 2;
