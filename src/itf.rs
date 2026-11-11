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

use std::{
    ffi::CString,
    fs::File,
    io::{Error, Write},
    net::Ipv6Addr,
    process::Command,
};

use libc::if_nametoindex;
use tracing::{debug, trace};

trait CommandRun {
    fn run(&mut self) -> Result<(), Error>;
}

impl CommandRun for Command {
    fn run(&mut self) -> Result<(), Error> {
        trace!(
            program = self.get_program().to_str().unwrap(),
            args = ?self.get_args(),
            "running command"
        );

        self.status().and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(Error::other("Error running subprocess"))
            }
        })
    }
}

pub fn add_v6_addr(itf: &str, addr: &Ipv6Addr, prefix_len: u8) -> Result<(), Error> {
    debug!(
        itf,
        addr = format!("{}/{}", addr, prefix_len),
        "adding interface address"
    );

    Command::new("ip")
        .arg("addr")
        .arg("add")
        .arg(format!("{}/{}", addr, prefix_len))
        .arg("dev")
        .arg(itf)
        .run()
}

pub fn add_v6_route_direct(addr: &Ipv6Addr, itf: &str) -> Result<(), Error> {
    Command::new("ip")
        .arg("route")
        .arg("add")
        .arg(format!("{}", addr))
        .arg("dev")
        .arg(itf)
        .run()
}

pub fn chg_v6_route_direct(addr: &Ipv6Addr, itf: &str) -> Result<(), Error> {
    Command::new("ip")
        .arg("route")
        .arg("chg")
        .arg(format!("{}", addr))
        .arg("dev")
        .arg(itf)
        .run()
}

pub fn del_v6_route_direct(addr: &Ipv6Addr, itf: &str) -> Result<(), Error> {
    Command::new("ip")
        .arg("route")
        .arg("del")
        .arg(format!("{}", addr))
        .arg("dev")
        .arg(itf)
        .run()
}

pub fn set_mtu(itf: &str, mtu: u32) -> Result<(), Error> {
    debug!(itf, mtu, "setting interface MTU");

    Command::new("ip")
        .arg("link")
        .arg("set")
        .arg(itf)
        .arg("mtu")
        .arg(format!("{}", mtu))
        .run()
}

pub fn set_state(itf: &str, up: bool) -> Result<(), Error> {
    if up {
        debug!(itf, "bringing interface up");
    } else {
        debug!(itf, "bringing interface down");
    }

    Command::new("ip")
        .arg("link")
        .arg("set")
        .arg(itf)
        .arg(if up { "up" } else { "down " })
        .run()?;

    if up {
        File::create(format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", itf))?.write_all(b"0")?;
    }

    Ok(())
}

pub fn ifindex(itf: &str) -> Result<u32, Error> {
    Ok(unsafe { if_nametoindex(CString::new(itf)?.as_ptr()) })
}
