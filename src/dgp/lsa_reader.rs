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

use std::io::{Error, ErrorKind};

use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::info;

use crate::{
    dgp::LSA_MAX_SIZE,
    lsa::{Lsa, Unverified, deserialise, serialised_lsa_length},
};

pub struct LsaReader<'a, R> {
    buf: Vec<u8>,
    offset: usize,
    inner: &'a mut R,
}

impl<'a, R: AsyncRead + Unpin> LsaReader<'a, R> {
    pub fn new(inner: &'a mut R) -> LsaReader<'a, R> {
        LsaReader {
            buf: Vec::with_capacity(LSA_MAX_SIZE),
            offset: 0,
            inner,
        }
    }

    pub async fn read(&mut self) -> Result<Option<Lsa<Unverified>>, Error> {
        loop {
            let offset_buf = &self.buf[self.offset..];

            match serialised_lsa_length(offset_buf) {
                Ok(lsa_length) => {
                    if lsa_length > LSA_MAX_SIZE {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            format!(
                                "Received LSA is oversized: {} > {}",
                                lsa_length, LSA_MAX_SIZE
                            ),
                        ));
                    }

                    if lsa_length <= offset_buf.len() {
                        self.offset += lsa_length;

                        return deserialise(&offset_buf[..lsa_length]);
                    }

                    if self.offset + lsa_length > self.buf.capacity() {
                        self.scoot();

                        // This should not happen, as we allocate LSA_MAX_SIZE capacity.
                        // (If it does happen for some reason, we need to shrink the buffer
                        // again at some point.)
                        if lsa_length > self.buf.capacity() {
                            info!(
                                buf_len = self.buf.len(),
                                buf_capacity = self.buf.capacity(),
                                lsa_length,
                                "extending LsaReader buffer"
                            );

                            self.buf.reserve(lsa_length - self.buf.len());
                        }
                    }
                }
                Err(err) => {
                    if err.kind() != ErrorKind::UnexpectedEof {
                        return Err(err);
                    }

                    self.scoot();
                }
            }

            debug_assert_ne!(self.buf.spare_capacity_mut().len(), 0);

            let bytes_read = self
                .inner
                .read_buf(&mut self.buf.spare_capacity_mut())
                .await?;

            if bytes_read == 0 {
                return Err(Error::from(ErrorKind::UnexpectedEof));
            }

            // SAFETY: `bytes_read` additional bytes have just been written into the buffer
            unsafe {
                self.buf.set_len(self.buf.len() + bytes_read);
            }
        }
    }

    fn scoot(&mut self) {
        let offset = self.offset;

        if offset > 0 {
            self.buf.copy_within(offset.., 0);
            self.buf.truncate(self.buf.len() - offset);

            self.offset = 0;
        }
    }
}
