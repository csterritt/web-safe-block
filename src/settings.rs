/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! `config.toml` loading and the default file written by `write-config`.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::monitor::MonitorAddr;
use crate::upstream::Upstream;
use crate::users;

pub const CONFIG_FILE: &str = "config.toml";

pub const DEFAULT_CONFIG: &str = r#"# web-safe-block configuration. Every setting is required.

# sqlite3 users database, managed with `web-safe-block add-user`.
# A relative path is relative to the directory containing this file.
users_db = "users.db"

# Public-facing address (point Cloudflare Tunnel here).
listen_addr = "127.0.0.1:8080"

# Shared secret proving a request came through your CDN edge. Set it to the
# value your Cloudflare Request Header Transform Rule puts in the
# X-WSB-Edge-Auth header (e.g. `openssl rand -hex 32`); every request then
# needs that header or it is refused with 403. Empty: CF-Connecting-IP is
# trusted from loopback peers only, and any local process can forge it.
edge_secret = ""

# Protected server: http://host:port (no path), or unix:/absolute/path.sock.
upstream = "http://127.0.0.1:3000"

# Plain text shown in a paragraph above the sign-in form (HTML is escaped).
front_page_message = "Site Description Here"

# Session lifetime in seconds (180 days, about 6 months).
session_ttl_secs = 15552000

# Add the Secure flag to the session cookie. Set to false only for plain-http
# testing on a non-localhost hostname.
cookie_secure = true

# Local monitor: a loopback TCP address, or a unix socket (created with
# mode 0600, only this user can connect; a relative path is relative to
# the directory containing this file). A TCP monitor requires a monitor
# pass phrase; create one with `set-monitor-passphrase`.
monitor_addr = "unix:monitor.sock"

# How many unreported events the monitor queue keeps.
monitor_queue_len = 100

# Maximum request-header block size (bytes) accepted on a client connection;
# larger ones get 431 and a closed connection.
max_header_size = 16384

# Maximum per-connection read buffer (bytes); bounds the memory a client can
# pin with large headers. Hyper requires at least 8192.
max_buf_size = 16384

# Maximum client connections served at once; extras wait in the listen
# backlog. Each connection can retain up to max_buf_size of buffer.
max_connections = 100

# Largest read buffer (bytes) an upstream connection may grow; an upstream
# response whose header block does not fit gets the client a 502.
upstream_max_buf_size = 65536
"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSettings {
    users_db: PathBuf,
    listen_addr: SocketAddr,
    edge_secret: String,
    upstream: String,
    front_page_message: String,
    session_ttl_secs: u64,
    cookie_secure: bool,
    monitor_addr: String,
    monitor_queue_len: usize,
    max_header_size: usize,
    max_buf_size: usize,
    max_connections: usize,
    upstream_max_buf_size: usize,
}

#[derive(Clone)]
pub struct Settings {
    /// Resolved against the config file's directory.
    pub users_db: PathBuf,
    pub listen_addr: SocketAddr,
    /// Shared edge secret; empty means the loopback-trust rule applies.
    pub edge_secret: String,
    pub upstream: Upstream,
    pub front_page_message: String,
    pub session_ttl_secs: u64,
    pub cookie_secure: bool,
    pub monitor_addr: MonitorAddr,
    /// Monitor pass phrase hash file, next to the config file (fixed name;
    /// not a config key).
    pub monitor_passphrase_path: PathBuf,
    pub monitor_queue_len: usize,
    pub max_header_size: usize,
    pub max_buf_size: usize,
    pub max_connections: usize,
    pub upstream_max_buf_size: usize,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("users_db", &self.users_db)
            .field("listen_addr", &self.listen_addr)
            .field(
                "edge_secret",
                &if self.edge_secret.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("upstream", &self.upstream)
            .field("front_page_message", &self.front_page_message)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("cookie_secure", &self.cookie_secure)
            .field("monitor_addr", &self.monitor_addr)
            .field("monitor_passphrase_path", &self.monitor_passphrase_path)
            .field("monitor_queue_len", &self.monitor_queue_len)
            .field("max_header_size", &self.max_header_size)
            .field("max_buf_size", &self.max_buf_size)
            .field("max_connections", &self.max_connections)
            .field("upstream_max_buf_size", &self.upstream_max_buf_size)
            .finish()
    }
}

fn hint(path: &Path) -> String {
    let flag = if path == Path::new(CONFIG_FILE) {
        String::new()
    } else {
        format!(" -c {}", path.display())
    };
    format!("create one with: web-safe-block{flag} write-config")
}

/// Load and validate a config file. Every setting must be present.
pub fn load(path: &Path) -> Result<Settings, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(format!(
                "config file {} not found; {}",
                path.display(),
                hint(path)
            ));
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    // The file may hold the edge secret and names the pass-phrase files.
    users::warn_if_files_exposed(&[path.to_path_buf()]);
    let raw: RawSettings = toml::from_str(&text)
        .map_err(|e| format!("invalid config file {}: {e}", path.display()))?;
    let bad = |msg: String| format!("invalid config file {}: {msg}", path.display());

    let upstream: Upstream = raw.upstream.parse().map_err(&bad)?;
    let monitor_addr: MonitorAddr = match raw.monitor_addr.parse().map_err(&bad)? {
        // A relative unix path resolves against this file's directory,
        // exactly like users_db below.
        MonitorAddr::Unix(p) if p.is_relative() => match path.parent() {
            Some(dir) => MonitorAddr::Unix(dir.join(p)),
            None => MonitorAddr::Unix(p),
        },
        m => m,
    };
    if raw.users_db.as_os_str().is_empty() {
        return Err(bad("users_db must not be empty".into()));
    }
    if !raw.edge_secret.is_empty()
        && (raw.edge_secret.len() < 32 || !raw.edge_secret.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(bad(
            "edge_secret must be empty or at least 32 printable ASCII characters (no spaces)"
                .into(),
        ));
    }
    if raw.monitor_queue_len == 0 {
        return Err(bad("monitor_queue_len must be at least 1".into()));
    }
    if raw.session_ttl_secs == 0 {
        return Err(bad("session_ttl_secs must be at least 1".into()));
    }
    if raw.max_buf_size < 8192 {
        return Err(bad("max_buf_size must be at least 8192".into()));
    }
    if raw.max_header_size < 1024 {
        return Err(bad("max_header_size must be at least 1024".into()));
    }
    if raw.max_header_size > raw.max_buf_size {
        return Err(bad(format!(
            "max_header_size must be at most max_buf_size ({})",
            raw.max_buf_size
        )));
    }
    if raw.max_connections == 0 {
        return Err(bad("max_connections must be at least 1".into()));
    }
    if raw.upstream_max_buf_size < 8192 {
        return Err(bad("upstream_max_buf_size must be at least 8192".into()));
    }
    if raw.session_ttl_secs > 315_360_000 {
        return Err(bad(
            "session_ttl_secs must be at most 315360000 (10 years)".into()
        ));
    }
    let users_db = match path.parent() {
        Some(dir) if raw.users_db.is_relative() => dir.join(&raw.users_db),
        _ => raw.users_db,
    };
    let monitor_passphrase_path = path
        .parent()
        .map(|dir| dir.join(crate::monitor_auth::MONITOR_PASSPHRASE_FILE))
        .unwrap_or_else(|| PathBuf::from(crate::monitor_auth::MONITOR_PASSPHRASE_FILE));
    Ok(Settings {
        users_db,
        listen_addr: raw.listen_addr,
        edge_secret: raw.edge_secret,
        upstream,
        front_page_message: raw.front_page_message,
        session_ttl_secs: raw.session_ttl_secs,
        cookie_secure: raw.cookie_secure,
        monitor_addr,
        monitor_passphrase_path,
        monitor_queue_len: raw.monitor_queue_len,
        max_header_size: raw.max_header_size,
        max_buf_size: raw.max_buf_size,
        max_connections: raw.max_connections,
        upstream_max_buf_size: raw.upstream_max_buf_size,
    })
}

/// Write [`DEFAULT_CONFIG`] to `path`, refusing to overwrite an existing
/// file. The file is created owner-only (0600): it can hold a secret.
pub fn write_default(path: &Path) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => {
            format!("{} already exists; not overwriting it", path.display())
        }
        _ => format!("cannot create {}: {e}", path.display()),
    })?;
    file.write_all(DEFAULT_CONFIG.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir(name: &str) -> crate::test_support::TempDir {
        crate::test_support::TempDir::new(&format!("settings-{name}"))
    }

    fn load_str(text: &str) -> Result<Settings, String> {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = temp_dir(&N.fetch_add(1, Ordering::SeqCst).to_string());
        let path = dir.join(CONFIG_FILE);
        std::fs::write(&path, text).unwrap();
        load(&path)
    }

    fn replace(key: &str, line: &str) -> String {
        DEFAULT_CONFIG
            .lines()
            .map(|l| {
                if l.starts_with(&format!("{key} =")) {
                    line
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn default_config_loads() {
        let dir = temp_dir("default");
        let path = dir.join(CONFIG_FILE);
        write_default(&path).unwrap();
        let s = load(&path).unwrap();
        assert_eq!(s.users_db, dir.join("users.db"));
        assert_eq!(s.listen_addr, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(s.upstream, "http://127.0.0.1:3000".parse().unwrap());
        assert_eq!(s.front_page_message, "Site Description Here");
        assert_eq!(s.session_ttl_secs / 86_400, 180);
        assert!(s.cookie_secure);
        assert_eq!(
            s.monitor_addr,
            crate::monitor::MonitorAddr::Unix(dir.join("monitor.sock"))
        );
        assert_eq!(s.monitor_queue_len, 100);
        assert_eq!(s.max_header_size, 16384);
        assert_eq!(s.max_buf_size, 16384);
        assert_eq!(s.max_connections, 100);
        assert_eq!(s.upstream_max_buf_size, 65536);

        let err = write_default(&path).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn write_default_creates_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let path = dir.join(CONFIG_FILE);
        write_default(&path).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn missing_file() {
        let err = load(Path::new("/nonexistent/wsb/config.toml")).unwrap_err();
        assert!(err.contains("not found"), "{err}");
        assert!(
            err.contains("-c /nonexistent/wsb/config.toml write-config"),
            "{err}"
        );
        let err = load(Path::new(CONFIG_FILE)).unwrap_err();
        assert!(err.ends_with("web-safe-block write-config"), "{err}");
    }

    #[test]
    fn missing_setting() {
        for key in ["cookie_secure", "edge_secret", "upstream_max_buf_size"] {
            let err = load_str(&replace(key, "")).unwrap_err();
            assert!(err.contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn edge_secret_validation() {
        // Too short, and a value with a space, are rejected.
        for line in [
            "edge_secret = \"short\"",
            "edge_secret = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            "edge_secret = \"a aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
        ] {
            let err = load_str(&replace("edge_secret", line)).unwrap_err();
            assert!(err.contains("edge_secret"), "{line}: {err}");
        }
        // 32 printable characters are accepted; empty stays the default.
        let s = load_str(&replace(
            "edge_secret",
            "edge_secret = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
        ))
        .unwrap();
        assert_eq!(s.edge_secret.len(), 32);
        let s = load_str(DEFAULT_CONFIG).unwrap();
        assert!(s.edge_secret.is_empty());
    }

    #[test]
    fn unknown_setting() {
        let err = load_str(&format!("{DEFAULT_CONFIG}\nlisten_port = 1\n")).unwrap_err();
        assert!(err.contains("listen_port"), "{err}");
    }

    #[test]
    fn invalid_values() {
        for (key, line, needle) in [
            ("upstream", "upstream = \"https://x\"", "http://"),
            ("upstream", "upstream = \"not a uri\"", "upstream"),
            (
                "upstream",
                "upstream = \"http://x/app\"",
                "must not have a path or query",
            ),
            (
                "upstream",
                "upstream = \"http://user:pass@127.0.0.1:3000\"",
                "userinfo",
            ),
            ("users_db", "users_db = \"\"", "users_db"),
            (
                "upstream",
                "upstream = \"http://x?a=1\"",
                "must not have a path or query",
            ),
            (
                "monitor_addr",
                "monitor_addr = \"0.0.0.0:8081\"",
                "loopback",
            ),
            (
                "monitor_queue_len",
                "monitor_queue_len = 0",
                "monitor_queue_len",
            ),
            (
                "session_ttl_secs",
                "session_ttl_secs = 0",
                "session_ttl_secs",
            ),
            (
                "session_ttl_secs",
                "session_ttl_secs = 9999999999",
                "10 years",
            ),
            ("listen_addr", "listen_addr = \"localhost\"", "listen_addr"),
            ("cookie_secure", "cookie_secure = \"yes\"", "cookie_secure"),
            ("max_buf_size", "max_buf_size = 8191", "8192"),
            (
                "upstream_max_buf_size",
                "upstream_max_buf_size = 8191",
                "upstream_max_buf_size",
            ),
            ("max_header_size", "max_header_size = 512", "1024"),
            ("max_header_size", "max_header_size = 32768", "max_buf_size"),
            ("max_connections", "max_connections = 0", "max_connections"),
        ] {
            let err = load_str(&replace(key, line)).unwrap_err();
            assert!(err.contains(needle), "{line}: {err}");
        }
    }

    #[test]
    fn upstream_unix_socket() {
        let s = load_str(&replace("upstream", "upstream = \"unix:/run/app.sock\"")).unwrap();
        assert_eq!(
            s.upstream,
            crate::upstream::Upstream::Unix(Path::new("/run/app.sock").into())
        );
        assert_eq!(s.upstream.to_string(), "unix:/run/app.sock");

        for (line, needle) in [
            ("upstream = \"unix:\"", "unix:/absolute/path"),
            ("upstream = \"unix:run/app.sock\"", "absolute"),
            ("upstream = \"unix://run/app.sock\"", "unix:/absolute/path"),
        ] {
            let err = load_str(&replace("upstream", line)).unwrap_err();
            assert!(err.contains(needle), "{line}: {err}");
        }
    }

    #[test]
    fn monitor_addr_unix_socket() {
        let s = load_str(&replace(
            "monitor_addr",
            "monitor_addr = \"unix:/run/wsb/monitor.sock\"",
        ))
        .unwrap();
        assert_eq!(
            s.monitor_addr,
            crate::monitor::MonitorAddr::Unix(Path::new("/run/wsb/monitor.sock").into())
        );

        // A relative unix path resolves against the config file's dir.
        let dir = temp_dir("relmon");
        let path = dir.join(CONFIG_FILE);
        std::fs::write(
            &path,
            replace("monitor_addr", "monitor_addr = \"unix:mon.sock\""),
        )
        .unwrap();
        let s = load(&path).unwrap();
        assert_eq!(
            s.monitor_addr,
            crate::monitor::MonitorAddr::Unix(dir.join("mon.sock"))
        );

        for (line, needle) in [
            ("monitor_addr = \"unix:\"", "requires a path"),
            ("monitor_addr = \"unix://x\"", "unix:/path"),
            ("monitor_addr = \"not an addr\"", "monitor_addr"),
        ] {
            let err = load_str(&replace("monitor_addr", line)).unwrap_err();
            assert!(err.contains(needle), "{line}: {err}");
        }
    }

    #[test]
    fn upstream_root_slash_ok() {
        let s = load_str(&replace(
            "upstream",
            "upstream = \"http://127.0.0.1:3000/\"",
        ))
        .unwrap();
        assert_eq!(s.upstream, "http://127.0.0.1:3000/".parse().unwrap());
    }

    #[test]
    fn debug_redacts_edge_secret() {
        let secret = "correct-horse-secret-0123456789abcdef!!";
        let s = load_str(&replace(
            "edge_secret",
            &format!("edge_secret = \"{secret}\""),
        ))
        .unwrap();
        let dbg = format!("{s:?}");
        assert!(!dbg.contains(secret), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        // An empty secret prints <empty>, never a blank-looking value.
        let s = load_str(&replace("edge_secret", "edge_secret = \"\"")).unwrap();
        assert!(format!("{s:?}").contains("<empty>"));
    }

    #[test]
    fn absolute_users_db_kept() {
        let s = load_str(&replace("users_db", "users_db = \"/var/lib/wsb/users.db\"")).unwrap();
        assert_eq!(s.users_db, Path::new("/var/lib/wsb/users.db"));
    }
}
