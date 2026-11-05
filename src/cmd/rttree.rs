/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2026 Lennert Buytenhek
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

use std::{cell::Cell, io::Error};

use dvpn::{
    Config, dgp,
    lsa::valid::Remote,
    rib::{CspfCollection, LsaSet},
};
use tokio::signal;

pub async fn rttree(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            lsas.update_adj_rib(&updates);

            lsas.cspf_tree(&config.local_id)
                .print_successors(&lsas, &config.local_id);
        }
    });

    let ctrl_c_monitor = async {
        signal::ctrl_c().await.unwrap();

        eprintln!("SIGINT received, shutting down");
        shutdown.set(true);
    };

    tokio::select! {
        _ = dgp_monitor => { },
        _ = ctrl_c_monitor => { },
    }

    Ok(())
}
