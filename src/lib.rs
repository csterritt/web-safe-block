/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#[cfg(not(unix))]
compile_error!("web-safe-block supports Unix (Linux, macOS) only");

mod app;
mod auth;
pub mod edge_auth;
mod passphrase_file;
mod proxy;
mod rate_limit;
mod server;
mod sessions;
mod stall_io;
mod state;
#[cfg(test)]
mod test_support;
mod upstream;
mod util;

pub mod monitor;
pub mod monitor_auth;
pub mod settings;
pub mod users;

pub use app::build_router;
pub use server::serve;
pub use state::{Config, Limits};
pub use upstream::Upstream;
pub use util::{log_err, log_out, set_plain_warnings};
