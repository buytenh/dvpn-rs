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
    io::{Error, ErrorKind, IoSlice},
    os::fd::AsRawFd,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

pub struct ArcTcpStream<'a> {
    inner: &'a Arc<TcpStream>,
}

impl<'a> ArcTcpStream<'a> {
    pub fn new(inner: &'a Arc<TcpStream>) -> Self {
        ArcTcpStream { inner }
    }
}

impl<'a> AsyncRead for ArcTcpStream<'a> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), Error>> {
        loop {
            match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => match self.inner.try_read_buf(buf) {
                    Ok(_n) => break Poll::Ready(Ok(())),
                    Err(err) => {
                        if err.kind() != ErrorKind::WouldBlock {
                            break Poll::Ready(Err(err));
                        }
                    }
                },
                Poll::Ready(Err(err)) => break Poll::Ready(Err(err)),
                Poll::Pending => break Poll::Pending,
            };
        }
    }
}

impl<'a> AsyncWrite for ArcTcpStream<'a> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Error>> {
        loop {
            match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => match self.inner.try_write(buf) {
                    Ok(n) => break Poll::Ready(Ok(n)),
                    Err(err) => {
                        if err.kind() != ErrorKind::WouldBlock {
                            break Poll::Ready(Err(err));
                        }
                    }
                },
                Poll::Ready(Err(err)) => break Poll::Ready(Err(err)),
                Poll::Pending => break Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        // tokio TcpStream flush is a no-op

        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        // We can't use AsyncWrite::poll_shutdown() or AsyncWriteExt::shutdown()
        // on the inner TcpStream, as those both require a mutable reference to
        // the tokio TcpStream, so we resort to a hack instead.

        let ret = if unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) } == 0 {
            Ok(())
        } else {
            let err = Error::last_os_error();

            if err.kind() == ErrorKind::NotConnected {
                Ok(())
            } else {
                Err(err)
            }
        };

        Poll::Ready(ret)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, Error>> {
        loop {
            match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => match self.inner.try_write_vectored(bufs) {
                    Ok(n) => break Poll::Ready(Ok(n)),
                    Err(err) => {
                        if err.kind() != ErrorKind::WouldBlock {
                            break Poll::Ready(Err(err));
                        }
                    }
                },
                Poll::Ready(Err(err)) => break Poll::Ready(Err(err)),
                Poll::Pending => break Poll::Pending,
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
