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

mod cmd;

use std::{collections::BTreeMap, io::Error, panic, process, time::Duration};

use clap::{Parser, Subcommand};
use dvpn::{Config, dgp::DgpTask, tconn};
use tokio::{signal, task::spawn, time::sleep};
use tracing::debug;

#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    #[command(subcommand)]
    mode: Option<Mode>,

    /// Configuration file
    #[arg(name = "config.ini", short)]
    config: Option<String>,
}

#[derive(Clone, Debug, Subcommand)]
#[clap(rename_all = "kebab_case")]
enum Mode {
    #[command(long_flag = "check-config")]
    CheckConfig {
        /// Configuration file
        #[arg(name = "config.ini")]
        config: Option<String>,
    },

    #[command(long_flag = "dbmon")]
    Dbmon {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "gencert")]
    Gencert {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },

    #[command(long_flag = "hostmon")]
    Hostmon {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "mkgraph")]
    Mkgraph {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "mkhosts")]
    Mkhosts {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,

        suffix: Option<String>,
    },

    #[command(long_flag = "rtmon")]
    Rtmon {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "rttree")]
    Rttree {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "show-key-id")]
    ShowKeyId {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },

    #[command(long_flag = "show-key-id-base32")]
    ShowKeyIdBase32 {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    {
        tracing_subscriber::fmt::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .init();

        let orig_panic_hook = panic::take_hook();

        panic::set_hook(Box::new(move |panic_info| {
            orig_panic_hook(panic_info);
            process::exit(1);
        }));
    }

    let args = Args::parse();

    match &args.mode {
        None => dvpn(args.config.as_deref()).await,
        Some(Mode::CheckConfig { config }) => cmd::check_config(config.as_deref()),
        Some(Mode::Dbmon { config }) => cmd::dbmon(config.as_deref()).await,
        Some(Mode::Gencert { key }) => cmd::gencert(key),
        Some(Mode::Hostmon { config }) => cmd::hostmon(config.as_deref()).await,
        Some(Mode::Mkgraph { config }) => cmd::mkgraph(config.as_deref()).await,
        Some(Mode::Mkhosts { config, suffix }) => cmd::mkhosts(config.as_deref(), suffix).await,
        Some(Mode::Rtmon { config }) => cmd::rtmon(config.as_deref()).await,
        Some(Mode::Rttree { config }) => cmd::rttree(config.as_deref()).await,
        Some(Mode::ShowKeyId { key }) => cmd::show_key_id(key),
        Some(Mode::ShowKeyIdBase32 { key }) => cmd::show_key_id_base32(key),
    }
}

async fn dvpn(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let pkey = config
        .private_key
        .as_ref()
        .expect("no private key available");

    let dgp_task = DgpTask::new(&config.local_id, pkey, config.node_name().as_deref());

    let mut peer_tasks = BTreeMap::new();

    for (name, (hostname, peer_id)) in &config.connect_entries {
        debug!(name, hostname, ?peer_id, "starting peer connect task");

        let join_handle = spawn(tconn::connect(
            config.local_id,
            pkey.clone(),
            dgp_task.clone(),
            hostname.to_string(),
            *peer_id,
        ));

        peer_tasks.insert(name, join_handle);
    }

    signal::ctrl_c().await.unwrap();

    eprintln!("SIGINT received, shutting down");

    for (name, join_handle) in peer_tasks {
        debug!(name, "shutting down peer connect task");

        join_handle.abort();

        match join_handle.await {
            Ok(res) => res.unwrap(),
            Err(err) => assert!(err.is_cancelled()),
        }
    }

    // TODO; shut down DGP task properly
    sleep(Duration::from_millis(200)).await;

    Ok(())
}
