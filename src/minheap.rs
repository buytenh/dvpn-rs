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

use std::{collections::HashMap, hash::Hash, mem::replace};

#[derive(Debug)]
pub struct MinHeap<K, V>
where
    K: Clone + Eq + Hash,
    (V, K): PartialOrd,
{
    heap_index: HashMap<K, usize>,
    heap: Vec<(V, K)>,
}

impl<K: Clone + Eq + Hash, V> MinHeap<K, V>
where
    (V, K): PartialOrd,
{
    pub fn new() -> MinHeap<K, V> {
        MinHeap {
            heap_index: HashMap::new(),
            heap: Vec::new(),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.heap_index.get(key).map(|index| &self.heap[*index].0)
    }

    pub fn insert(&mut self, key: K, value: V) {
        match self.heap_index.get(&key) {
            None => {
                let index = self.heap.len();
                self.heap.push((value, key.clone()));
                self.heap_index.insert(key, index);

                self.pull_up(index);
            }
            Some(index) => {
                let old_value_key = (replace(&mut self.heap[*index].0, value), key);

                if self.heap[*index] < old_value_key {
                    self.pull_up(*index);
                } else if self.heap[*index] > old_value_key {
                    self.push_down(*index);
                }
            }
        }
    }

    fn pull_up(&mut self, mut index: usize) {
        while index != 0 {
            let parent = (index - 1) / 2;

            if self.heap[parent] <= self.heap[index] {
                break;
            }

            self.swap(index, parent);
            index = parent;
        }
    }

    fn push_down(&mut self, mut index: usize) {
        loop {
            let mut index_min = index;

            let child_left = 2 * index + 1;
            if child_left < self.heap.len() && self.heap[child_left] < self.heap[index_min] {
                index_min = child_left;
            }

            let child_right = 2 * index + 2;
            if child_right < self.heap.len() && self.heap[child_right] < self.heap[index_min] {
                index_min = child_right;
            }

            if index == index_min {
                break;
            }

            self.swap(index, index_min);
            index = index_min;
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        *self.heap_index.get_mut(&self.heap[a].1).unwrap() = a;
        *self.heap_index.get_mut(&self.heap[b].1).unwrap() = b;
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    pub fn peek_first(&self) -> Option<(&K, &V)> {
        self.heap.first().map(|kv| (&kv.1, &kv.0))
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        if !self.is_empty() {
            Some(self.remove_index(0))
        } else {
            None
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<(K, V)> {
        self.heap_index
            .get(key)
            .copied()
            .map(|index| self.remove_index(index))
    }

    fn remove_index(&mut self, index: usize) -> (K, V) {
        let last_index = self.len() - 1;
        if index != last_index {
            self.swap(index, last_index);
        }

        let value_key = self.heap.pop().unwrap();
        assert_eq!(self.heap_index.remove(&value_key.1), Some(last_index));

        if index != last_index {
            if self.heap[index] < value_key {
                self.pull_up(index);
            } else if self.heap[index] > value_key {
                self.push_down(index);
            }
        }

        (value_key.1, value_key.0)
    }

    pub fn heap(&self) -> &[(V, K)] {
        &self.heap
    }
}

impl<K: Clone + Eq + Hash, V> Default for MinHeap<K, V>
where
    (V, K): PartialOrd,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod test {
    use rand::seq::SliceRandom;

    use super::MinHeap;

    #[test]
    fn test_basic() {
        let mut heap = MinHeap::<u8, u32>::new();

        assert!(heap.is_empty());

        let id00 = 0x00;

        heap.insert(id00, 42);

        assert_eq!(heap.len(), 1);
        assert_eq!(heap.get(&id00), Some(&42));

        let id20 = 0x20;

        heap.insert(id20, 5);

        assert_eq!(heap.len(), 2);
        assert_eq!(heap.get(&id00), Some(&42));
        assert_eq!(heap.get(&id20), Some(&5));

        assert_eq!(heap.peek_first().map(|(k, v)| (*k, *v)), Some((id20, 5)));
        assert_eq!(heap.pop_first(), Some((id20, 5)));

        assert_eq!(heap.len(), 1);

        assert_eq!(heap.peek_first().map(|(k, v)| (*k, *v)), Some((id00, 42)));
        assert_eq!(heap.pop_first(), Some((id00, 42)));

        assert!(heap.is_empty());
    }

    #[test]
    fn test_pop() {
        for _ in 0..100 {
            let mut el = Vec::with_capacity(100);
            for i in 0..100 {
                el.push(i);
            }
            el.shuffle(&mut rand::thread_rng());

            let mut heap = MinHeap::<usize, usize>::new();
            for el in el {
                heap.insert(el, el);
            }

            for i in 0..100 {
                assert_eq!(heap.pop_first(), Some((i, i)));
            }
        }
    }

    #[test]
    fn test_remove() {
        for _ in 0..100 {
            let mut el = Vec::with_capacity(100);
            for i in 0..100 {
                el.push(i);
            }
            el.shuffle(&mut rand::thread_rng());

            let mut heap = MinHeap::<usize, usize>::new();
            for el in el {
                heap.insert(el, el);
            }

            let mut el = Vec::with_capacity(100);
            for i in 0..100 {
                el.push(i);
            }
            el.shuffle(&mut rand::thread_rng());

            for el in el {
                assert_eq!(heap.remove(&el), Some((el, el)));
            }

            assert!(heap.is_empty());
        }
    }

    #[test]
    fn test_key_order_tiebreaker() {
        let mut heap = MinHeap::<char, usize>::new();

        heap.insert('A', 1);
        heap.insert('B', 1);

        assert_eq!(heap.pop_first(), Some(('A', 1)));
        assert_eq!(heap.pop_first(), Some(('B', 1)));

        heap.insert('B', 1);
        heap.insert('A', 1);

        assert_eq!(heap.pop_first(), Some(('A', 1)));
        assert_eq!(heap.pop_first(), Some(('B', 1)));
    }
}
