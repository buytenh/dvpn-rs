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

use std::{
    io::Error,
    net::Ipv4Addr,
    str::FromStr,
    time::{Duration, Instant},
};

use dvpn::{
    addr_cloak::{cloak_addr, default_subnet_identifier, uncloak_addr},
    nodeid,
};

pub fn bench_addr_cloak() -> Result<(), Error> {
    let node_id = nodeid!("lalalalalalalalalalalalalalalalalalalalalalalalalal0");
    let node_ip = Ipv4Addr::from_str("192.168.88.100").unwrap();

    let subnet_identifier = default_subnet_identifier(
        Ipv4Addr::from_str("192.168.88.1").unwrap(),
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );

    for _ in 0..15 {
        let start = Instant::now();

        let mut loops = 0;

        loop {
            let _cloaked = cloak_addr(&node_id, node_ip, &subnet_identifier);

            loops += 1;

            let elapsed = start.elapsed();

            if elapsed >= Duration::from_secs(1) {
                println!("iter {:?} = {:?} / {}", elapsed / loops, elapsed, loops);
                break;
            }
        }
    }
    println!();

    let cloaked = cloak_addr(&node_id, node_ip, &subnet_identifier);

    for _ in 0..15 {
        let start = Instant::now();

        let mut loops = 0;

        loop {
            let _addr = uncloak_addr(&cloaked, &node_id, &subnet_identifier);

            loops += 1;

            let elapsed = start.elapsed();

            if elapsed >= Duration::from_secs(1) {
                println!("iter {:?} = {:?} / {}", elapsed / loops, elapsed, loops);
                break;
            }
        }
    }
    println!();

    Ok(())
}
