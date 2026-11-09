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
    collections::BTreeMap,
    fmt::Write as FmtWrite,
    fs::{File, remove_file, rename},
    io::{Error, Write as IoWrite},
    process::{Command, Stdio},
    sync::Arc,
};

use dvpn::{
    Config, NodeId, dgp,
    lsa::{Lsa, Valid, valid::Remote},
    rib::{CspfCollection, LsaSet},
};
use tokio::signal;

use crate::MkgraphMode;

const OUTFILE: &str = "graph.svg";

pub async fn mkgraph(config: Option<&str>, mode: &Option<MkgraphMode>) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let shutdown = Cell::new(false);

    let mut lsa_set = LsaSet::new();
    let mut image_written = false;

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() && !updates.is_empty() {
            lsa_set.update_adj_rib(&updates);

            println!("dumping graph");

            let mut graph = Graph::from_lsa_set(&lsa_set, &config.local_id);

            match mode {
                None => graph.draw_transit(false),
                Some(MkgraphMode::Spf { root }) => {
                    if let Some(root) = root {
                        if let Some(root_id) = find_node(&lsa_set, root) {
                            graph.do_cspf(&root_id, &lsa_set);
                        } else {
                            panic!("Can't find root node {}", root);
                        }
                    } else {
                        graph.do_cspf(&config.local_id, &lsa_set);
                    }

                    graph.draw_spf()
                }
                Some(MkgraphMode::Transit) => graph.draw_transit(true),
            }

            let graph = graph.write();

            println!("{}", graph);

            let outfile_tmp = format!("{}.new", OUTFILE);

            let mut dot = Command::new("dot")
                .arg("-Tsvg")
                .stdin(Stdio::piped())
                .stdout(File::create(&outfile_tmp).unwrap())
                .spawn()
                .unwrap();

            dot.stdin
                .take()
                .unwrap()
                .write_all(graph.as_bytes())
                .unwrap();

            dot.wait().unwrap();

            rename(outfile_tmp, OUTFILE).unwrap();

            if !image_written {
                #[allow(clippy::zombie_processes)]
                Command::new("eog")
                    .arg(OUTFILE)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();

                image_written = true;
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

    if image_written {
        let _ = remove_file(OUTFILE);
    }

    Ok(())
}

#[derive(Debug)]
struct Graph {
    nodes: BTreeMap<NodeId, Node>,
    edges: BTreeMap<(NodeId, NodeId), Edge>,
}

#[derive(Debug)]
struct Node {
    name: String,
    local_node: bool,
    missing_lsa: bool,
    metric: u32,
    draw: Option<NodeDraw>,
}

#[derive(Debug)]
struct NodeDraw {
    attributes: Option<String>,
}

#[derive(Debug)]
struct Edge {
    spf_direction_forward: Option<bool>,
    forward_metric: u16,
    backward_metric: Option<u16>,
    forward_peer_type: Option<PeerType>,
    draw: Option<EdgeDraw>,
}

#[derive(Clone, Copy, Debug)]
enum PeerType {
    Epeer,
    Customer,
    Transit,
    Ipeer,
}

#[derive(Debug)]
struct EdgeDraw {
    rank_direction: Option<RankDirection>,
    arrow_direction: ArrowDirection,
    label_from_to: String,
    label_to_from: String,
    attributes: Option<String>,
}

#[derive(Clone, Copy, Debug)]
enum RankDirection {
    Forward,
    Back,
    Same,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArrowDirection {
    None,
    Forward,
    Back,
    Both,
}

impl Graph {
    fn from_lsa_set(lsa_set: &LsaSet<Remote>, local_id: &NodeId) -> Self {
        let mut nodes = BTreeMap::new();

        let mut edges = BTreeMap::new();

        for (from_id, from_lsa) in &lsa_set.lsas {
            nodes.entry(*from_id).or_insert_with(|| Node {
                name: Self::lsa_name_base32hex(from_lsa),
                local_node: from_id == local_id,
                missing_lsa: false,
                metric: 0,
                draw: None,
            });
        }

        for (from_id, from_lsa) in &lsa_set.lsas {
            for (to_id, forward_peer_info) in from_lsa.peers() {
                nodes.entry(*to_id).or_insert_with(|| Node {
                    name: format!("{}", to_id)[..16].to_owned(),
                    local_node: to_id == local_id,
                    missing_lsa: true,
                    metric: 0,
                    draw: None,
                });

                if !edges.contains_key(&(*to_id, *from_id)) {
                    let forward_metric = forward_peer_info.metric;

                    let backward_peer_info = lsa_set
                        .lsas
                        .get(to_id)
                        .and_then(|to_lsa| to_lsa.peer_info(from_id));

                    let backward_metric = backward_peer_info
                        .as_ref()
                        .map(|backward_peer_info| backward_peer_info.metric);

                    let forward_peer_type =
                        backward_peer_info.as_ref().and_then(|backward_peer_info| {
                            match (
                                forward_peer_info.is_transit,
                                forward_peer_info.is_customer,
                                backward_peer_info.is_transit,
                                backward_peer_info.is_customer,
                            ) {
                                (false, false, false, false) => Some(PeerType::Epeer),
                                (false, true, true, false) => Some(PeerType::Customer),
                                (true, false, false, true) => Some(PeerType::Transit),
                                (true, true, true, true) => Some(PeerType::Ipeer),
                                _ => None,
                            }
                        });

                    edges.insert(
                        (*from_id, *to_id),
                        Edge {
                            spf_direction_forward: None,
                            forward_metric,
                            backward_metric,
                            forward_peer_type,
                            draw: None,
                        },
                    );
                }
            }
        }

        Graph { nodes, edges }
    }

    fn do_cspf(&mut self, origin_id: &NodeId, lsa_set: &LsaSet<Remote>) {
        let cspf = lsa_set.cspf_tree(origin_id);

        for (from_id, to_edges) in &cspf.node_successors {
            for (to_id, metric) in to_edges {
                self.nodes.get_mut(to_id).unwrap().metric = *metric;

                if let Some(edge) = self.edges.get_mut(&(*from_id, *to_id)) {
                    edge.spf_direction_forward = Some(true);
                } else if let Some(edge) = self.edges.get_mut(&(*to_id, *from_id)) {
                    edge.spf_direction_forward = Some(false);
                } else if from_id != to_id {
                    panic!("Can't find SPF edge {} -> {} in edge list", from_id, to_id);
                }
            }
        }
    }

    fn lsa_name_base32hex<T>(lsa: &Arc<Lsa<Valid<T>>>) -> String {
        lsa.node_name()
            .map(|name| name.to_owned())
            .unwrap_or_else(|| format!("{}", lsa.id())[..16].to_owned())
    }

    fn draw_transit(&mut self, same_none: bool) {
        let same_none = match same_none {
            false => Some(RankDirection::Same),
            true => None,
        };

        for node in self.nodes.values_mut() {
            let attributes = if node.local_node {
                Some("color=blue fontcolor=blue".to_owned())
            } else if node.missing_lsa {
                Some("color=yellow fontcolor=yellow".to_owned())
            } else {
                None
            };

            node.draw = Some(NodeDraw { attributes });
        }

        for ((_from, _to), edge) in &mut self.edges {
            let rank_direction = match edge.forward_peer_type {
                None => same_none,
                Some(PeerType::Epeer) => same_none,
                Some(PeerType::Customer) => Some(RankDirection::Forward),
                Some(PeerType::Transit) => Some(RankDirection::Back),
                Some(PeerType::Ipeer) => same_none,
            };

            let arrow_direction = match edge.forward_peer_type {
                None => ArrowDirection::None,
                Some(PeerType::Epeer) => ArrowDirection::None,
                Some(PeerType::Customer) => ArrowDirection::Back,
                Some(PeerType::Transit) => ArrowDirection::Forward,
                Some(PeerType::Ipeer) => ArrowDirection::Both,
            };

            let (label_from_to, label_to_from) = if let Some(backward_metric) = edge.backward_metric
                && edge.forward_metric != backward_metric
            {
                (
                    format!("{}/{}", edge.forward_metric, backward_metric),
                    format!("{}/{}", backward_metric, edge.forward_metric),
                )
            } else {
                (
                    format!("{}", edge.forward_metric),
                    format!("{}", edge.forward_metric),
                )
            };

            let attributes = match edge.backward_metric {
                None => Some("color=yellow fontcolor=yellow".to_owned()),
                Some(_) => None,
            };

            edge.draw = Some(EdgeDraw {
                rank_direction,
                arrow_direction,
                label_from_to,
                label_to_from,
                attributes,
            });
        }
    }

    fn draw_spf(&mut self) {
        for node in self.nodes.values_mut() {
            let label = if node.metric != 0 {
                format!("{} ({})", node.name, node.metric)
            } else {
                node.name.clone()
            };

            let attr = if node.missing_lsa {
                format!("label=\"{}\" color=yellow fontcolor=yellow", label)
            } else {
                format!("label=\"{}\"", label)
            };

            node.draw = Some(NodeDraw {
                attributes: Some(attr),
            });
        }

        for ((_from, _to), edge) in &mut self.edges {
            if let Some(spf_direction_forward) = edge.spf_direction_forward {
                let rank_direction = match spf_direction_forward {
                    false => Some(RankDirection::Back),
                    true => Some(RankDirection::Forward),
                };

                let arrow_direction = match spf_direction_forward {
                    false => ArrowDirection::Back,
                    true => ArrowDirection::Forward,
                };

                let label_from_to = format!("{}", edge.forward_metric);

                let label_to_from = format!("{}", edge.backward_metric.unwrap());

                let attributes = None;

                edge.draw = Some(EdgeDraw {
                    rank_direction,
                    arrow_direction,
                    label_from_to,
                    label_to_from,
                    attributes,
                });
            }
        }
    }

    fn write(&self) -> String {
        let mut out = String::new();

        writeln!(out, "digraph dvpn {{").unwrap();
        writeln!(out, "\trankdir = LR;").unwrap();

        for node in self.nodes.values() {
            if let Some(draw) = node.draw.as_ref() {
                if let Some(attributes) = draw.attributes.as_ref() {
                    writeln!(out, "\t\"{}\" [ {} ];", node.name, attributes).unwrap();
                } else {
                    writeln!(out, "\t\"{}\";", node.name).unwrap();
                }
            }
        }

        for ((from, to), edge) in &self.edges {
            if let Some(draw) = edge.draw.as_ref() {
                let mut from_name = self
                    .nodes
                    .get(from)
                    .map(|node| node.name.to_owned())
                    .unwrap_or_else(|| format!("{}", from));

                let mut to_name = self
                    .nodes
                    .get(to)
                    .map(|node| node.name.to_owned())
                    .unwrap_or_else(|| format!("{}", to));

                let mut arrow_direction = draw.arrow_direction;

                let mut label_from_to = &draw.label_from_to;
                let mut label_to_from = &draw.label_to_from;

                let mut attr = String::new();

                if let Some(attributes) = draw.attributes.as_ref() {
                    attr += &format!(" {}", attributes);
                }

                match draw.rank_direction {
                    None => {
                        attr += " constraint=false";
                    }
                    Some(RankDirection::Forward) => {}
                    Some(RankDirection::Back) => {
                        (from_name, to_name) = (to_name, from_name);
                        (label_from_to, label_to_from) = (label_to_from, label_from_to);

                        if arrow_direction == ArrowDirection::Forward {
                            arrow_direction = ArrowDirection::Back;
                        } else if arrow_direction == ArrowDirection::Back {
                            arrow_direction = ArrowDirection::Forward;
                        }
                    }
                    Some(RankDirection::Same) => {
                        attr += " rank=same";
                    }
                }

                let label = match arrow_direction {
                    ArrowDirection::None => label_from_to,
                    ArrowDirection::Forward => label_from_to,
                    ArrowDirection::Back => label_to_from,
                    ArrowDirection::Both => label_from_to,
                };

                attr += match arrow_direction {
                    ArrowDirection::None => " dir=none",
                    ArrowDirection::Forward => " dir=forward",
                    ArrowDirection::Back => " dir=back",
                    ArrowDirection::Both => " dir=both",
                };

                writeln!(
                    out,
                    "\t\"{}\" -> \"{}\" [ label=\"{}\"{} ]",
                    from_name, to_name, label, attr
                )
                .unwrap();
            }
        }

        writeln!(out, "}}").unwrap();

        out
    }
}

fn find_node(lsa_set: &LsaSet<Remote>, name: &str) -> Option<NodeId> {
    for (id, lsa) in &lsa_set.lsas {
        if let Some(lsa_name) = lsa.node_name()
            && lsa_name == name
        {
            return Some(*id);
        }
    }

    None
}
