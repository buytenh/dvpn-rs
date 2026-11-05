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

use std::{
    cell::Cell,
    fs::{File, remove_file, rename},
    io::{Error, Write},
    process::{Command, Stdio},
    sync::Arc,
};

use dvpn::{
    Config, NodeId, dgp,
    lsa::{Lsa, PeerInfo, Valid, valid::Remote},
    rib::{CspfCollection, LsaCspfTree, LsaSet},
};
use tokio::signal;

const OUTFILE: &str = "graph.svg";

pub async fn mkgraph(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let shutdown = Cell::new(false);

    let mut lsas = LsaSet::new();
    let mut image_written = false;

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() && !updates.is_empty() {
            lsas.update_adj_rib(&updates);

            make_graph(&config.local_id, &lsas, &mut image_written).unwrap();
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

    if image_written {
        remove_file(OUTFILE).unwrap();
    }

    Ok(())
}

fn make_graph(
    origin_id: &NodeId,
    lsas: &LsaSet<Remote>,
    image_written: &mut bool,
) -> Result<(), Error> {
    println!("dumping graph");

    let cspf = lsas.cspf_tree(origin_id);

    let graph = write_graph(origin_id, lsas, &cspf)?;

    let outfile_tmp = format!("{}.new", OUTFILE);

    let mut dot = Command::new("dot")
        .arg("-Tsvg")
        .stdin(Stdio::piped())
        .stdout(File::create(&outfile_tmp)?)
        .spawn()?;

    dot.stdin.take().unwrap().write_all(&graph[..])?;

    dot.wait()?;

    rename(outfile_tmp, OUTFILE)?;

    if !*image_written {
        Command::new("eog")
            .arg(OUTFILE)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        *image_written = true;
    }

    Ok(())
}

fn write_graph(
    origin_id: &NodeId,
    lsas: &LsaSet<Remote>,
    cspf: &LsaCspfTree,
) -> Result<Vec<u8>, Error> {
    let mut graph = Vec::new();

    writeln!(graph, "digraph g {{")?;
    writeln!(graph, "\trankdir = RL;")?;

    match lsas.lsas.get(origin_id) {
        Some(lsa) => writeln!(graph, "\t\"{}\" [ color=yellow ]", lsa_name_base32(lsa))?,
        None => writeln!(graph, "\t\"{}\" [ color=yellow ]", origin_id)?,
    };

    for (from_id, from_lsa) in &lsas.lsas {
        let from_name = lsa_name_base32(from_lsa);

        for (to_id, forward) in from_lsa.peers() {
            match lsas.lsas.get(to_id) {
                None => {
                    write_ghost_edge(&mut graph, &from_name, to_id, &forward)?;
                }
                Some(to_lsa) => {
                    if from_id < to_id {
                        write_edge(
                            &mut graph, cspf, from_id, &from_name, to_id, &forward, to_lsa,
                        )?;
                    }
                }
            }
        }
    }

    writeln!(graph, "}}")?;

    Ok(graph)
}

fn lsa_name_base32<T>(lsa: &Arc<Lsa<Valid<T>>>) -> String {
    lsa.node_name()
        .map(|name| name.to_owned())
        .unwrap_or_else(|| format!("{}", lsa.id()))
}

fn write_ghost_edge(
    graph: &mut Vec<u8>,
    from_name: &str,
    to_id: &NodeId,
    forward: &PeerInfo,
) -> Result<(), Error> {
    writeln!(graph, "\t\"{}\" [ color=red fontcolor=red ]", to_id)?;

    writeln!(
        graph,
        "\t\"{}\" -> \"{}\" [ color=red fontcolor=red label=\"{}\" ];",
        from_name, to_id, forward.metric
    )?;

    Ok(())
}

fn write_edge(
    graph: &mut Vec<u8>,
    cspf: &LsaCspfTree,
    from_id: &NodeId,
    from_name: &str,
    to_id: &NodeId,
    forward: &PeerInfo,
    to_lsa: &Arc<Lsa<Valid<Remote>>>,
) -> Result<(), Error> {
    let to_name = lsa_name_base32(to_lsa);

    match to_lsa.peer_info(from_id) {
        None => {
            writeln!(
                graph,
                "\t\"{}\" -> \"{}\" [ dir=none color=red ];",
                from_name, to_name
            )?;
        }
        Some(reverse) => {
            let label = if forward.metric == reverse.metric {
                format!(" label=\"{}\"", forward.metric)
            } else {
                format!(" label=\"{}/{}\"", forward.metric, reverse.metric)
            };

            let color = if cspf.is_edge_on_spf_tree(from_id, to_id) {
                " color=yellow"
            } else {
                ""
            };

            match (
                forward.is_transit,
                forward.is_customer,
                reverse.is_transit,
                reverse.is_customer,
            ) {
                // epeer
                (false, false, false, false) => {
                    writeln!(
                        graph,
                        "\t\"{}\" -> \"{}\" [ dir=none{}{} ];",
                        from_name, to_name, label, color
                    )?;
                }

                // customer
                (false, true, true, false) => {
                    writeln!(
                        graph,
                        "\t\"{}\" -> \"{}\" [ dir=back{}{} ];",
                        from_name, to_name, label, color
                    )?;
                }

                // transit
                (true, false, false, true) => {
                    writeln!(
                        graph,
                        "\t\"{}\" -> \"{}\" [ dir=forward{}{} ];",
                        from_name, to_name, label, color
                    )?;
                }

                // ipeer
                (true, true, true, true) => {
                    writeln!(
                        graph,
                        "\t\"{}\" -> \"{}\" [ dir=both{}{} ];",
                        from_name, to_name, label, color
                    )?;
                }

                // other
                _ => {
                    writeln!(
                        graph,
                        "\t\"{}\" -> \"{}\" [ dir=none{} color=red ];",
                        from_name, to_name, label
                    )?;
                }
            }
        }
    }

    Ok(())
}
