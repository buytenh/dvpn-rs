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

use std::thread;

use tokio::{
    runtime,
    runtime::LocalOptions,
    sync::oneshot,
    task::{JoinHandle, spawn},
};

pub fn threaded_spawn<F, G>(name: impl Into<String>, produce_future: G) -> JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: Send,
    G: FnOnce() -> F + Send + 'static,
{
    let name = name.into();

    spawn(async {
        let (tx, rx) = oneshot::channel();

        thread::Builder::new()
            .name(name)
            .spawn(|| {
                let ret = runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build_local(LocalOptions::default())
                    .unwrap()
                    .block_on(produce_future());

                let _ = tx.send(ret);
            })
            .unwrap();

        rx.await.unwrap()
    })
}
