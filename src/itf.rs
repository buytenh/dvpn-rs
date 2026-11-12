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

use std::{io::Error, net::Ipv6Addr, process::Command};

use tracing::trace;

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
