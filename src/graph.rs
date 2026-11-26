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
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    hash::Hash,
};

use crate::MinHeap;

pub trait Graph {
    type Vertex;

    fn edges(&self, from: &Self::Vertex) -> impl Iterator<Item = (Self::Vertex, u16)>;
}

// `predecessor` can't be a reference as node IDs can be dynamically generated
#[derive(Clone, Debug)]
struct PredecessorCost<T> {
    cost: u32,
    predecessor: T,
}

impl<T> Eq for PredecessorCost<T> {}

impl<T> Ord for PredecessorCost<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cost.cmp(&other.cost)
    }
}

impl<T> PartialEq for PredecessorCost<T> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<T> PartialOrd for PredecessorCost<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn dijkstra<T, U, F>(graph: T, root: &U, mut tree_edge_found: F)
where
    T: Graph<Vertex = U>,
    U: Copy + Hash + Ord,
    F: FnMut(U, U, u32),
{
    let mut visited = HashSet::new();
    let mut unvisited_to_best_predecessor = MinHeap::new();

    unvisited_to_best_predecessor.insert(
        *root,
        PredecessorCost {
            cost: 0,
            predecessor: *root,
        },
    );

    while let Some((from, pc)) = unvisited_to_best_predecessor.pop_first() {
        tree_edge_found(pc.predecessor, from, pc.cost);

        visited.insert(from);

        // predecessor -> from -> to
        for (to, metric) in graph.edges(&from) {
            if let Some(cost) = pc.cost.checked_add(u32::from(metric)) {
                let new_pc = PredecessorCost {
                    cost,
                    predecessor: from,
                };

                let should_insert = match unvisited_to_best_predecessor.get(&to) {
                    None => !visited.contains(&to),
                    Some(pc) => new_pc < *pc,
                };

                if should_insert {
                    unvisited_to_best_predecessor.insert(to, new_pc);
                }
            }
        }
    }
}

pub fn find_reachable_nodes<T, U, F>(graph: T, exclude: &[U], root: &U, mut node_found: F)
where
    T: Graph<Vertex = U>,
    U: Copy + Hash + Ord,
    F: FnMut(U),
{
    let mut visited = HashSet::new();
    let mut unvisited = BTreeSet::new();

    for el in exclude {
        visited.insert(*el);
    }

    unvisited.insert(*root);

    while let Some(from) = unvisited.first() {
        let from = *from;

        node_found(from);

        visited.insert(from);
        unvisited.remove(&from);

        for (to, _metric) in graph.edges(&from) {
            if !visited.contains(&to) {
                unvisited.insert(to);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::collections::BTreeMap;

    use super::{Graph, dijkstra};

    #[test]
    fn basic() {
        let edges = [('A', 'B', 10), ('B', 'C', 10)];

        let ret = run_dijkstra(&edges, 'A');

        assert_eq!(ret.get(&'A'), Some(&('A', 0)));
        assert_eq!(ret.get(&'B'), Some(&('A', 10)));
        assert_eq!(ret.get(&'C'), Some(&('B', 20)));
    }

    #[test]
    fn shorter_indirect() {
        let edges = [('A', 'C', 100), ('A', 'B', 10), ('B', 'C', 10)];

        let ret = run_dijkstra(&edges, 'A');

        assert_eq!(ret.get(&'A'), Some(&('A', 0)));
        assert_eq!(ret.get(&'B'), Some(&('A', 10)));
        assert_eq!(ret.get(&'C'), Some(&('B', 20)));
    }

    #[test]
    fn equal_cost_prefer_direct() {
        let edges = [('A', 'B', 1), ('B', 'C', 1), ('A', 'C', 2)];

        let ret = run_dijkstra(&edges, 'A');

        assert_eq!(ret.get(&'A'), Some(&('A', 0)));
        assert_eq!(ret.get(&'B'), Some(&('A', 1)));
        assert_eq!(ret.get(&'C'), Some(&('A', 2)));
    }

    fn run_dijkstra(edges: &[(char, char, u16)], root: char) -> BTreeMap<char, (char, u32)> {
        let edges = Edges { edges };

        let mut reachable = BTreeMap::<char, (char, u32)>::new();

        dijkstra(&edges, &root, |from, to, cost| {
            reachable.insert(to, (from, cost));
        });

        reachable
    }

    struct Edges<'a> {
        edges: &'a [(char, char, u16)],
    }

    impl Graph for &Edges<'_> {
        type Vertex = char;

        fn edges(&self, from: &char) -> impl Iterator<Item = (char, u16)> {
            self.edges.iter().filter_map(move |(edge_from, to, cost)| {
                if *edge_from == *from {
                    Some((*to, *cost))
                } else {
                    None
                }
            })
        }
    }
}
