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
        None => cmd::dvpn(args.config.as_deref()).await,
        Some(Mode::CheckConfig { config }) => cmd::check_config(config.as_deref()),
        Some(Mode::Dbmon { config }) => cmd::dbmon(config.as_deref()).await,
        Some(Mode::Gencert { key }) => cmd::gencert(key),
        Some(Mode::Hostmon { config }) => cmd::hostmon(config.as_deref()).await,
        Some(Mode::Mkgraph { config }) => cmd::mkgraph(config.as_deref()).await,
        Some(Mode::Mkhosts { config, suffix }) => cmd::mkhosts(config.as_deref(), suffix).await,
        Some(Mode::Rtmon { config }) => cmd::rtmon(config.as_deref()).await,
        Some(Mode::Rttree { config }) => cmd::rttree(config.as_deref()).await,
        Some(Mode::ShowKeyIdBase32Hex { key }) => cmd::show_key_id_base32hex(key),
        Some(Mode::ShowKeyIdHex { key }) => cmd::show_key_id_hex(key),
    }
}
