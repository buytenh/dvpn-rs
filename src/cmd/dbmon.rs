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

use std::{cell::Cell, io::Error, panic};

use dvpn::{
    Config, NodeId, dgp,
    lsa::valid::Remote,
    rib::{LsaCollection, LsaSet},
};
use time::{OffsetDateTime, format_description};
use tokio::signal;

pub async fn dbmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();

    let format = format_description::parse_borrowed::<3>(
        "[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] [year] [offset_hour sign:mandatory]:[offset_minute]",
    ).unwrap();

    let mut last_update_time = None;

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() && !updates.is_empty() {
            let now = OffsetDateTime::now_local().unwrap();

            if last_update_time != Some(now.unix_timestamp()) {
                println!("===== {} =====", now.format(&format).unwrap());
                last_update_time = Some(now.unix_timestamp());
            }

            for update in &updates {
                if update.new_lsa.is_none() {
                    println!("lsa del: [{:#}]", lsa_name(&lsas, update.node_id()));
                }
            }

            lsas.update_adj_rib(&updates);

            for update in &updates {
                if update.old_lsa.is_none() {
                    println!("lsa add: [{:#}]", lsa_name(&lsas, update.node_id()));
                } else if update.new_lsa.is_some() {
                    println!("lsa mod: [{:#}]", lsa_name(&lsas, update.node_id()));
                }
            }

            println!();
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

fn lsa_name<T>(lsa_set: &LsaSet<T>, node_id: &NodeId) -> String {
    if let Some(lsa) = lsa_set.best_lsa(node_id)
        && let Some(node_name) = lsa.node_name()
    {
        format!("{}({:#})", node_name, node_id)
    } else {
        format!("{:#}", node_id)
    }
}
