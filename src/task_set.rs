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

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, btree_map},
    mem::{replace, take},
    pin::Pin,
    rc,
    rc::Rc,
    sync,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};

pub struct TaskSet<T> {
    task_state: Rc<RefCell<TaskState<T>>>,
    wake_state: Arc<Mutex<TaskWakeState>>,
}

struct TaskState<T> {
    next_task_id: u64,
    tasks: BTreeMap<u64, Task<T>>,
}

enum Task<T> {
    Sleeping(Pin<Box<dyn Future<Output = T>>>),
    Running,
}

struct TaskWakeState {
    tasks_active: BTreeSet<u64>,
    waker: Option<Waker>,
}

impl<T> TaskSet<T> {
    pub fn new() -> Self {
        TaskSet {
            task_state: Rc::new(RefCell::new(TaskState {
                next_task_id: 1,
                tasks: BTreeMap::new(),
            })),
            wake_state: Arc::new(Mutex::new(TaskWakeState {
                tasks_active: BTreeSet::new(),
                waker: None,
            })),
        }
    }

    // TODO: tie task to TaskSet lifetime and get rid of 'static bound
    pub fn spawn<F>(&self, task: F) -> AbortHandle<T>
    where
        F: Future<Output = T> + 'static,
        T: 'static,
    {
        Self::do_spawn(&self.task_state, &self.wake_state, task)
    }

    fn do_spawn<F>(
        task_state: &Rc<RefCell<TaskState<T>>>,
        wake_state: &Arc<Mutex<TaskWakeState>>,
        task: F,
    ) -> AbortHandle<T>
    where
        F: Future<Output = T> + 'static,
        T: 'static,
    {
        let task_id = {
            let mut task_state = task_state.borrow_mut();

            let task_id = task_state.next_task_id;

            task_state.next_task_id = task_id + 1;

            task_state
                .tasks
                .insert(task_id, Task::Sleeping(Box::pin(task)));

            task_id
        };

        let waker = {
            let mut wake_state = wake_state.lock().unwrap();

            wake_state.tasks_active.insert(task_id);

            take(&mut wake_state.waker)
        };

        // This should only happen via TaskSetHandle::spawn(), not via TaskSet::spawn()
        if let Some(waker) = waker {
            waker.wake();
        }

        AbortHandle {
            task_state: Rc::downgrade(task_state),
            task_id,
        }
    }

    pub fn spawn_handle(&self) -> TaskSetHandle<T> {
        TaskSetHandle {
            task_state: Rc::downgrade(&self.task_state),
            wake_state: Arc::downgrade(&self.wake_state),
        }
    }
}

impl<T> Default for TaskSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Future for TaskSet<T> {
    type Output = !;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let tasks_active = {
            let mut wake_state = self.wake_state.lock().unwrap();

            match &mut wake_state.waker {
                None => wake_state.waker = Some(cx.waker().clone()),
                Some(waker) => waker.clone_from(cx.waker()),
            }

            take(&mut wake_state.tasks_active)
        };

        if !tasks_active.is_empty() {
            let mut waker = Arc::new(TaskWaker {
                wake_state: Arc::downgrade(&self.wake_state),
                task_id: 0,
            });

            // TODO: coalesce borrow_mut around the loop
            for id in tasks_active {
                // The task may have finished or have been aborted
                let task = self
                    .task_state
                    .borrow_mut()
                    .tasks
                    .get_mut(&id)
                    .map(|task_ref| task_ref.extract_sleeping());

                if let Some(mut task) = task {
                    Arc::make_mut(&mut waker).task_id = id;

                    let waker = Waker::from(waker.clone());

                    let mut cx = Context::from_waker(&waker);

                    let ret = task.as_mut().poll(&mut cx);

                    // Entry will have disappeared if the task aborted itself
                    if let btree_map::Entry::Occupied(mut occupied) =
                        self.task_state.borrow_mut().tasks.entry(id)
                    {
                        if ret.is_pending() {
                            occupied.insert(Task::Sleeping(task));
                        } else {
                            occupied.remove();
                        }
                    }
                }
            }
        }

        Poll::Pending
    }
}

impl<T> Task<T> {
    fn extract_sleeping(&mut self) -> Pin<Box<dyn Future<Output = T>>> {
        match replace(self, Task::Running) {
            Task::Sleeping(task) => task,
            Task::Running => panic!(),
        }
    }
}

#[derive(Debug)]
pub struct AbortHandle<T> {
    task_state: rc::Weak<RefCell<TaskState<T>>>,
    task_id: u64,
}

impl<T> AbortHandle<T> {
    pub fn abort(&self) {
        if let Some(task_state) = self.task_state.upgrade() {
            task_state.borrow_mut().tasks.remove(&self.task_id);
        }
    }
}

// TODO: we want our waker to be (Weak<Mutex<TaskWakeState>>, u64) instead of
// Arc<(Weak<Mutex<TaskWakeState>>, u64)>, but creating Wakers using the Wake
// trait forces us into having the superfluous outer Arc<>
#[derive(Clone)]
struct TaskWaker {
    wake_state: sync::Weak<Mutex<TaskWakeState>>,
    task_id: u64,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        Self::wake_by_ref(&self)
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(wake_state) = self.wake_state.upgrade() {
            let waker = {
                let mut wake_state = wake_state.lock().unwrap();

                wake_state.tasks_active.insert(self.task_id);

                take(&mut wake_state.waker)
            };

            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

pub struct TaskSetHandle<T> {
    task_state: rc::Weak<RefCell<TaskState<T>>>,
    wake_state: sync::Weak<Mutex<TaskWakeState>>,
}

impl<T> TaskSetHandle<T> {
    pub fn spawn<F>(&self, task: F) -> Option<AbortHandle<T>>
    where
        F: Future<Output = T> + 'static,
        T: 'static,
    {
        if let Some(task_state) = self.task_state.upgrade()
            && let Some(wake_state) = self.wake_state.upgrade()
        {
            Some(TaskSet::do_spawn(&task_state, &wake_state, task))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use futures::pending;
    use tokio::{sync::oneshot, time::sleep};

    use super::{AbortHandle, TaskSet};

    #[tokio::test]
    async fn test_spawn_task() {
        let task_set = TaskSet::new();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        task_set.spawn(async {
            shutdown_tx.send(()).unwrap();
        });

        tokio::select! {
            _ = task_set => unreachable!(),
            ret = shutdown_rx => ret.unwrap(),
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_spawn_nested() {
        for _ in 0..25 {
            let mut task_set = TaskSet::new();

            let (shutdown_tx, shutdown_rx) = oneshot::channel();

            let task_set_handle = task_set.spawn_handle();

            tokio::select! {
                _ = &mut task_set => unreachable!(),
                _ = async {
                    sleep(Duration::from_millis(1)).await;

                    task_set_handle.spawn(async {
                        shutdown_tx.send(()).unwrap();
                    });

                    loop {
                        pending!();
                    }
                } => {},
                ret = shutdown_rx => ret.unwrap(),
                _ = sleep(Duration::from_millis(10)) => panic!(),
            }
        }
    }

    #[tokio::test]
    async fn test_task_abort() {
        let task_set = TaskSet::new();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let abort_handle = task_set.spawn(async {
            let _shutdown_tx = shutdown_tx;

            loop {
                pending!();
            }
        });

        abort_handle.abort();

        tokio::select! {
            _ = task_set => {},
            ret = shutdown_rx => {
                ret.unwrap_err();
            },
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_task_deferred_abort() {
        let task_set = TaskSet::new();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let abort_handle = task_set.spawn(async {
            let _shutdown_tx = shutdown_tx;

            loop {
                pending!();
            }
        });

        tokio::select! {
            _ = task_set => {},
            _ = async {
                sleep(Duration::from_millis(10)).await;

                abort_handle.abort();

                loop {
                    pending!();
                }
            } => {},
            ret = shutdown_rx => {
                ret.unwrap_err();
            },
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_task_ready_drop() {
        let task_set = TaskSet::new();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        task_set.spawn(async {
            let _shutdown_tx = shutdown_tx;
        });

        tokio::select! {
            _ = task_set => {},
            ret = shutdown_rx => {
                ret.unwrap_err();
            },
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_task_set_drop() {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        {
            let task_set = TaskSet::new();

            task_set.spawn(async {
                let _shutdown_tx = shutdown_tx;

                loop {
                    pending!();
                }
            });
        }

        tokio::select! {
            ret = shutdown_rx => {
                ret.unwrap_err();
            },
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_task_self_abort() {
        let task_set = TaskSet::new();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let (abort_handle_tx, abort_handle_rx) = oneshot::channel();

        let abort_handle = task_set.spawn(async {
            let _shutdown_tx = shutdown_tx;

            let abort_handle: AbortHandle<!> = abort_handle_rx.await.unwrap();

            abort_handle.abort();

            loop {
                pending!();
            }
        });

        abort_handle_tx.send(abort_handle).unwrap();

        tokio::select! {
            _ = task_set => {},
            ret = shutdown_rx => {
                ret.unwrap_err();
            },
            _ = sleep(Duration::from_secs(1)) => panic!(),
        }
    }

    #[tokio::test]
    async fn test_late_task_abort() {
        let abort_handle = {
            let task_set = TaskSet::new();

            task_set.spawn(async {
                loop {
                    pending!();
                }
            })
        };

        abort_handle.abort();
    }
}
