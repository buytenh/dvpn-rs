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

use std::{fmt::Debug, thread};

use tokio::{runtime, runtime::LocalOptions, sync::oneshot, task::JoinHandle};
use tracing::Span;

pub async fn threaded_spawn<F, G>(
    name: impl Into<String>,
    produce_future: G,
) -> JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: Debug + Send,
    G: FnOnce() -> F + Send + 'static,
{
    let name = name.into();

    let current_span = Span::current();

    let (handle_tx, handle_rx) = oneshot::channel();

    thread::Builder::new()
        .name(name)
        .spawn(move || {
            let _guard = current_span.enter();

            let runtime = runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build_local(LocalOptions::default())
                .unwrap();

            let (thread_shutdown_wait_tx, thread_shutdown_wait_rx) = oneshot::channel();

            let join_handle =
                runtime.spawn_local(run_notify(produce_future(), thread_shutdown_wait_tx));

            handle_tx.send(join_handle).unwrap();

            runtime.block_on(thread_shutdown_wait_rx).unwrap_err();
        })
        .unwrap();

    handle_rx.await.unwrap()
}

async fn run_notify<F>(run: F, thread_shutdown_wait_tx: oneshot::Sender<()>) -> F::Output
where
    F: Future,
{
    let ret = run.await;

    drop(thread_shutdown_wait_tx);

    ret
}
