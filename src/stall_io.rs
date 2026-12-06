/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! A write-stall timeout shared by client and upstream connections.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::client::legacy::connect::{Connected, Connection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A stream wrapper that fails a write, flush, or shutdown with
/// `TimedOut` once it has been pending for `stall`; `message` names the
/// peer in the error. Reads pass through untouched.
pub(crate) struct StallTimeoutIo<T> {
    inner: T,
    stall: Duration,
    message: &'static str,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<T> StallTimeoutIo<T> {
    pub(crate) fn new(inner: T, stall: Duration, message: &'static str) -> Self {
        StallTimeoutIo {
            inner,
            stall,
            message,
            sleep: None,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> StallTimeoutIo<T> {
    /// Run one write-side operation; any Ready disarms the stall timer, a
    /// Pending arms it, and the timer firing reports TimedOut.
    fn poll_write_op<R>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        op: impl FnOnce(&mut T, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        let this = self.get_mut();
        match op(&mut this.inner, cx) {
            Poll::Ready(r) => {
                this.sleep = None;
                Poll::Ready(r)
            }
            Poll::Pending => {
                if this.sleep.is_none() {
                    this.sleep = Some(Box::pin(tokio::time::sleep(this.stall)));
                }
                match this.sleep.as_mut().unwrap().as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, this.message)))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for StallTimeoutIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for StallTimeoutIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_op(cx, |s, cx| Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_op(cx, |s, cx| Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_op(cx, |s, cx| Pin::new(s).poll_shutdown(cx))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_op(cx, |s, cx| Pin::new(s).poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Delegates to the inner stream so pool metadata (e.g. the TCP
/// addresses of an `HttpConnector` connection) survives the wrapper.
impl<T: Connection> Connection for StallTimeoutIo<T> {
    fn connected(&self) -> Connected {
        self.inner.connected()
    }
}
