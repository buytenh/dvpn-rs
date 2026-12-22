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

use std::{io::Error, panic, process};

use clap::{Parser, Subcommand};
use tokio::runtime::{Builder, LocalOptions};

#[derive(Debug, Parser)]
struct Args {
    #[command(subcommand)]
    tool: Option<Tool>,

    /// Configuration file
    #[arg(name = "config.ini", short)]
    config: Option<String>,
}

#[derive(Debug, Subcommand)]
#[clap(rename_all = "kebab_case")]
enum Tool {
    #[command(hide = true, long_flag = "bench-addr-cloak")]
    BenchAddrCloak,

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

    #[command(long_flag = "gencerts")]
    Gencerts {
        /// Keys to generate a certificate chain from
        #[arg(name = "key.pem", required = true)]
        key: Vec<String>,
    },

    #[command(long_flag = "hostmon")]
    Hostmon {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,
    },

    #[command(long_flag = "mkfilters")]
    Mkfilters {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,

        /// Filtering node
        #[arg(name = "node name")]
        filtering_node: String,
    },

    #[command(long_flag = "mkgraph")]
    Mkgraph {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,

        #[command(subcommand)]
        mode: Option<MkgraphMode>,
    },

    #[command(long_flag = "mkhosts")]
    Mkhosts {
        /// Configuration file
        #[arg(name = "config.ini", short)]
        config: Option<String>,

        suffix: Option<String>,
    },

    #[command(hide = true, long_flag = "monitor-default-subnet")]
    MonitorDefaultSubnet,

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

    #[command(long_flag = "show-key-id-base32-hex")]
    ShowKeyIdBase32Hex {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },

    #[command(long_flag = "show-key-id-hex")]
    ShowKeyIdHex {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },

    #[command(long_flag = "show-key-id-hex-nocolon")]
    ShowKeyIdHexNocolon {
        /// Key to show the fingerprint of
        #[arg(name = "key.pem")]
        key: String,
    },

    #[command(long_flag = "version")]
    Version,
}

#[derive(Debug, Subcommand)]
#[clap(rename_all = "kebab_case")]
pub enum MkgraphMode {
    #[command(long_flag = "spf")]
    Spf {
        /// Root node
        #[arg(name = "node name")]
        root: Option<String>,
    },

    #[command(long_flag = "transit")]
    Transit,
}

fn main() {
    Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build_local(LocalOptions::default())
        .unwrap()
        .block_on(async_main())
        .unwrap();
}

async fn async_main() -> Result<(), Error> {
    {
        tracing_subscriber::fmt::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_target(false)
            .init();

        let orig_panic_hook = panic::take_hook();

        panic::set_hook(Box::new(move |panic_info| {
            orig_panic_hook(panic_info);
            process::exit(1);
        }));
    }

    let args = Args::parse();

    match &args.tool {
        None => cmd::dvpn(args.config.as_deref()).await,
        Some(Tool::BenchAddrCloak) => cmd::bench_addr_cloak(),
        Some(Tool::CheckConfig { config }) => cmd::check_config(config.as_deref()),
        Some(Tool::Dbmon { config }) => cmd::dbmon(config.as_deref()).await,
        Some(Tool::Gencerts { key }) => {
            cmd::gencerts(&key.iter().map(|s| s.as_str()).collect::<Vec<&str>>())
        }
        Some(Tool::Hostmon { config }) => cmd::hostmon(config.as_deref()).await,
        Some(Tool::Mkfilters {
            config,
            filtering_node,
        }) => cmd::mkfilters(config.as_deref(), filtering_node).await,
        Some(Tool::Mkgraph { config, mode }) => cmd::mkgraph(config.as_deref(), mode).await,
        Some(Tool::Mkhosts { config, suffix }) => cmd::mkhosts(config.as_deref(), suffix).await,
        Some(Tool::MonitorDefaultSubnet) => cmd::monitor_default_subnet().await,
        Some(Tool::Rtmon { config }) => cmd::rtmon(config.as_deref()).await,
        Some(Tool::Rttree { config }) => cmd::rttree(config.as_deref()).await,
        Some(Tool::ShowKeyIdBase32Hex { key }) => cmd::show_key_id_base32hex(key),
        Some(Tool::ShowKeyIdHex { key }) => cmd::show_key_id_hex(key),
        Some(Tool::ShowKeyIdHexNocolon { key }) => cmd::show_key_id_hex_nocolon(key),
        Some(Tool::Version) => {
            println!(
                "dvpn {} {} ({})",
                env!("PROFILE"),
                env!("CARGO_PKG_VERSION"),
                env!("GIT_VERSION")
            );

            Ok(())
        }
    }
}
