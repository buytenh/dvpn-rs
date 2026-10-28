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

use std::{cell::Cell, collections::BTreeMap, fs::read, io::Error, panic, process, time::Duration};

use clap::{Parser, Subcommand};
use dvpn::{
    Config, NodeId, cert, dgp,
    dgp::DgpTask,
    lsa::valid::Remote,
    rib::{CspfCollection, LsaSet},
    tconn,
};
use openssl::pkey::PKey;
use tokio::{signal, sync::oneshot, task::spawn, time, time::sleep};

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
    let args = Args::parse();

    {
        let orig_panic_hook = panic::take_hook();

        panic::set_hook(Box::new(move |panic_info| {
            orig_panic_hook(panic_info);
            process::exit(1);
        }));
    }

    match &args.mode {
        None => dvpn(args.config.as_deref()).await,
        Some(Mode::Gencert { key }) => gencert(key),
        Some(Mode::Hostmon { config }) => hostmon(config.as_deref()).await,
        Some(Mode::Mkgraph { config }) => cmd::mkgraph(config.as_deref()).await,
        Some(Mode::Mkhosts { config, suffix }) => mkhosts(config.as_deref(), suffix).await,
        Some(Mode::Rtmon { config }) => rtmon(config.as_deref()).await,
        Some(Mode::Rttree { config }) => rttree(config.as_deref()).await,
        Some(Mode::ShowKeyId { key }) => show_key_id(key),
        Some(Mode::ShowKeyIdBase32 { key }) => show_key_id_base32(key),
    }
}

async fn dvpn(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let pkey = config
        .private_key
        .as_ref()
        .expect("no private key available");

    let dgp_task = DgpTask::new(
        &config.local_id,
        pkey,
        config
            .node_name
            .as_deref()
            .filter(|hostname| !hostname.is_empty()),
    );

    let mut peer_tasks = BTreeMap::new();

    for (name, (hostname, peer_id)) in &config.connect_entries {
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
        println!("shutting down {}", name);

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

fn gencert(file: &str) -> Result<(), Error> {
    let key = read(file)?;

    let pkey = PKey::private_key_from_pem(&key)?;

    let cert = cert::generate_self_signed(&pkey)?;

    let pem = cert.to_pem()?;

    print!("{}", str::from_utf8(&pem).unwrap());

    Ok(())
}

async fn hostmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let shutdown = Cell::new(false);

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            for update in updates {
                let addr = update.node_id().to_orchid();
                let old_name = update.old_lsa.as_ref().and_then(|lsa| lsa.node_name());
                let new_name = update.new_lsa.as_ref().and_then(|lsa| lsa.node_name());

                if let Some(old_name) = old_name {
                    if let Some(new_name) = new_name {
                        if old_name != new_name {
                            println!("-{} {}", addr, old_name);
                            println!("+{} {}", addr, new_name);
                        }
                    } else {
                        println!("-{} {}", addr, old_name);
                    }
                } else if let Some(new_name) = new_name {
                    println!("+{} {}", addr, new_name);
                }
            }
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

async fn mkhosts(config: Option<&str>, suffix: &Option<String>) -> Result<(), Error> {
    let config = Config::parse(config);

    let suffix = suffix.as_deref().unwrap_or("");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let shutdown_tx = Cell::new(Some(shutdown_tx));

    let monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if let Some(sender) = shutdown_tx.take() {
            for update in updates {
                let addr = update.node_id().to_orchid();
                let new_name = update.new_lsa.as_ref().and_then(|lsa| lsa.node_name());

                if let Some(new_name) = new_name {
                    println!("{} {}{}", addr, new_name, suffix);
                }
            }

            sender.send(()).unwrap();
        }
    });

    tokio::select! {
        _ = monitor => { },
        _ = shutdown_rx => { },
        _ = time::sleep(Duration::from_secs(10)) => {
            eprintln!("timeout reading from remote")
        },
    }

    Ok(())
}

async fn rtmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();
    let mut routes: BTreeMap<NodeId, NodeId> = BTreeMap::new();

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            lsas.update_adj_rib(updates);

            let mut routes_computed = lsas.cspf_tree(&config.local_id).nexthop;

            routes.retain(|dest, nh| {
                let addr = dest.to_orchid();
                let destname = lsas.lsa_name(dest);

                match routes_computed.remove(dest) {
                    None => {
                        println!("-{}({}) via {}", addr, destname, lsas.lsa_name(nh));
                        false
                    }
                    Some(nh_new) => {
                        if *nh != nh_new {
                            println!("-{}({}) via {}", addr, destname, lsas.lsa_name(nh));
                            println!("+{}({}) via {}", addr, destname, lsas.lsa_name(&nh_new));
                        }
                        true
                    }
                }
            });

            for (dest, nh) in routes_computed {
                let addr = dest.to_orchid();
                let destname = lsas.lsa_name(&dest);

                println!("+{}({}) via {}", addr, destname, lsas.lsa_name(&nh));

                routes.insert(dest, nh);
            }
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

async fn rttree(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            lsas.update_adj_rib(updates);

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

fn show_key_id(file: &str) -> Result<(), Error> {
    let key = read(file).unwrap();

    if let Ok(key) = PKey::public_key_from_pem(&key) {
        println!("{}", NodeId::from_pkey(&key).unwrap());
    } else if let Ok(key) = PKey::private_key_from_pem(&key) {
        println!("{}", NodeId::from_pkey(&key).unwrap());
    } else {
        eprintln!("error parsing {}", file);
    }

    Ok(())
}

fn show_key_id_base32(file: &str) -> Result<(), Error> {
    let key = read(file).unwrap();

    if let Ok(key) = PKey::public_key_from_pem(&key) {
        println!("{:#}", NodeId::from_pkey(&key).unwrap());
    } else if let Ok(key) = PKey::private_key_from_pem(&key) {
        println!("{:#}", NodeId::from_pkey(&key).unwrap());
    } else {
        eprintln!("error parsing {}", file);
    }

    Ok(())
}
