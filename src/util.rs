/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Header, cookie, and HTML helpers shared by the request handlers.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

pub const SESSION_COOKIE: &str = "wsb_session";
/// Under `cookie_secure` the session cookie carries the `__Host-` prefix:
/// browsers then require Secure, Path=/ and no Domain, which keeps a
/// sibling subdomain from tossing a same-named cookie for our host
/// (session fixation into the attacker's account). The prefix itself
/// needs Secure, so the plain name stays when TLS is off.
pub const HOST_SESSION_COOKIE: &str = "__Host-wsb_session";

/// The configured session-cookie name.
pub(crate) fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        HOST_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

/// Either session-cookie name, for defensive stripping/dropping paths
/// that must match regardless of the configured one.
fn is_session_cookie_name(name: &[u8]) -> bool {
    name == SESSION_COOKIE.as_bytes() || name == HOST_SESSION_COOKIE.as_bytes()
}
pub const LOGIN_PATH: &str = "/__wsb/login";
pub const LOGOUT_PATH: &str = "/__wsb/logout";
/// The shared-secret header a CDN edge stamps on requests (Cloudflare
/// Transform Rule) to prove they came through the edge. Never forwarded.
pub const EDGE_AUTH_HEADER: &str = "x-wsb-edge-auth";
pub(crate) const PUBLIC_CACHE_ONE_HOUR: &str = "public, max-age=3600";

/// Every `name` cookie token in the Cookie header(s), in order — only the
/// configured name is honoured (a tossed cookie under the other name is
/// ignored). Works on raw bytes like `strip_session_cookie` so a non-UTF-8
/// sibling cookie can never hide the session cookie; only values that are
/// themselves valid UTF-8 are returned.
pub(crate) fn session_tokens(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for hv in headers.get_all(header::COOKIE).iter() {
        for part in hv.as_bytes().split(|b| *b == b';') {
            let part = part.trim_ascii();
            let Some(eq) = part.iter().position(|b| *b == b'=') else {
                continue;
            };
            if part[..eq].trim_ascii() != name.as_bytes() {
                continue;
            }
            if let Ok(v) = std::str::from_utf8(part[eq + 1..].trim_ascii()) {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// Remove either session-cookie name from the Cookie header(s),
/// rebuilding a single Cookie header (or removing it entirely if nothing
/// remains). Both names match regardless of configuration — a request
/// must never carry either upstream. Works on raw bytes so a non-UTF-8
/// Cookie header keeps its other cookies.
pub(crate) fn strip_session_cookie(headers: &mut HeaderMap) {
    let mut remaining: Vec<Vec<u8>> = Vec::new();
    for hv in headers.get_all(header::COOKIE).iter() {
        for part in hv.as_bytes().split(|b| *b == b';') {
            let part = part.trim_ascii();
            if part.is_empty() {
                continue;
            }
            let name = match part.iter().position(|b| *b == b'=') {
                Some(eq) => part[..eq].trim_ascii(),
                None => part,
            };
            if !is_session_cookie_name(name) {
                remaining.push(part.to_vec());
            }
        }
    }
    headers.remove(header::COOKIE);
    if !remaining.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&remaining.join(b"; ".as_slice()))
    {
        headers.insert(header::COOKIE, v);
    }
}

/// Percent-decode bytes once; invalid escapes are left literal.
fn percent_decode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// True if any `/`- or `\`-separated segment of `path` — after repeated
/// percent-decoding and ASCII-lowercasing — is `__wsb`. The raw path is
/// checked first, then each round percent-decodes the whole byte string
/// once (so `%2f`/`%5c` become separators in later rounds) until a round
/// changes nothing, up to 4 decode rounds; if the 4th still changes the
/// bytes the path is treated as reserved (fail closed). The reserved
/// namespace is matched broadly (case, encoding, separators, doubled
/// slashes, dot segments, repeated decoding) because the untrusted
/// upstream may normalize or decode a path more than once before routing
/// on it.
pub(crate) fn is_reserved_path(path: &str) -> bool {
    // With no '%' decoding changes nothing, so the slow path below would
    // stop after checking the raw path once: do that without allocating.
    if !path.contains('%') {
        return path
            .as_bytes()
            .split(|c| *c == b'/' || *c == b'\\')
            .any(|seg| seg.eq_ignore_ascii_case(b"__wsb"));
    }
    let mut cur: Vec<u8> = path.as_bytes().to_vec();
    for round in 0..4 {
        if cur
            .split(|c| *c == b'/' || *c == b'\\')
            .any(|seg| seg.eq_ignore_ascii_case(b"__wsb"))
        {
            return true;
        }
        let next = percent_decode(&cur);
        if next == cur {
            return false;
        }
        if round == 3 {
            // A 4th decode still changed the bytes: fail closed.
            return true;
        }
        cur = next;
    }
    false
}

/// Sanitize a `next` redirect target; falls back to `/`.
pub(crate) fn sanitize_next(next: &str) -> String {
    // Only the path part decides reservedness: a `__wsb` segment inside a
    // query or fragment is harmless, and a query/fragment must not be able
    // to hide one in the path.
    let path = next.split(['?', '#']).next().unwrap_or(next);
    let ok = next.len() <= 2048
        && next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/\\")
        && !is_reserved_path(path)
        && next.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        next.to_string()
    } else {
        "/".to_string()
    }
}

/// Bytes as lowercase hex: the stored format for salts, session tokens and
/// pass-phrase hashes. The two test copies (users.rs KAT,
/// tests/common/mod.rs `sha256_hex`) are deliberately independent oracles
/// — don't merge them.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Split an HTTP list header value on commas that are outside double-quoted
/// strings (a `\"` escape does not close the quote). `None` when a quote is
/// never closed: the commas inside cannot be trusted to be inside a string.
fn split_http_list(s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, b) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if b == b',' && !quoted {
            out.push(&s[start..i]);
            start = i + 1;
        }
    }
    if quoted {
        return None;
    }
    out.push(&s[start..]);
    Some(out)
}

/// Rewrite the caching headers of a gated upstream response so a shared
/// cache (e.g. a CDN) never serves it to another client: drop `public`,
/// `s-maxage=…` and `proxy-revalidate` directives, ensure `private` is
/// present, and remove CDN override headers.
pub(crate) fn rewrite_cache_control(headers: &mut HeaderMap) {
    for name in [
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
        "surrogate-control",
    ] {
        headers.remove(name);
    }
    let mut directives = Vec::new();
    for value in headers.get_all(header::CACHE_CONTROL).iter() {
        if let Ok(s) = value.to_str() {
            // An unclosed quote makes the comma structure unknowable: drop
            // the whole value rather than misparse it.
            let Some(list) = split_http_list(s) else {
                continue;
            };
            for d in list {
                let d = d.trim();
                if d.is_empty() {
                    continue;
                }
                let name = d.split('=').next().unwrap_or(d).trim();
                if name.eq_ignore_ascii_case("public")
                    || name.eq_ignore_ascii_case("s-maxage")
                    || name.eq_ignore_ascii_case("proxy-revalidate")
                {
                    continue;
                }
                directives.push(d.to_string());
            }
        }
    }
    headers.remove(header::CACHE_CONTROL);
    let mut out = String::from("private");
    for d in directives {
        if !d
            .split('=')
            .next()
            .unwrap_or(&d)
            .trim()
            .eq_ignore_ascii_case("private")
        {
            out.push_str(", ");
            out.push_str(&d);
        }
    }
    // `out` is built from header-safe text, but never let a parse failure
    // drop the header: a gate answer without Cache-Control could be
    // stored by a shared cache.
    let v = HeaderValue::from_str(&out).unwrap_or_else(|_| HeaderValue::from_static("private"));
    headers.insert(header::CACHE_CONTROL, v);
}

/// True if a Set-Cookie header value (raw bytes) sets the session cookie
/// under either name — upstream responses must never set either.
pub(crate) fn sets_session_cookie(value: &[u8]) -> bool {
    match value.iter().position(|b| *b == b'=') {
        Some(eq) => is_session_cookie_name(value[..eq].trim_ascii()),
        None => false,
    }
}

pub(crate) const PAGE_STYLE: &str =
    "<style>body,input,button{font-size:18pt}input{border:1px solid #000}</style>\n";

/// A `<p>` block holding `text` escaped; empty when `text` is `None`.
pub(crate) fn message_para(text: Option<&str>) -> String {
    text.map(|m| format!("<p>{}</p>\n", html_escape(m)))
        .unwrap_or_default()
}

/// The shared page shell: doctype, charset/viewport metas, title, style, then
/// `<body>` holding `inner`, which must already be built and escaped. `title`
/// is `&'static str` so it can only ever be a literal, never user input.
pub(crate) fn page_shell(title: &'static str, inner: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{title}</title>\n{PAGE_STYLE}</head>\n<body>\n{inner}</body>\n</html>\n"
    )
}

pub(crate) fn login_page(front: &str, message: Option<&str>, next: &str) -> String {
    let front = if front.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>\n", html_escape(front))
    };
    let msg = message_para(message);
    page_shell(
        "Login",
        &format!(
            "{front}{msg}<form method=\"post\" action=\"{LOGIN_PATH}\">\n<label for=\"user\">User name</label>\n<br/>\n<input type=\"text\" id=\"user\" name=\"user\" autocomplete=\"username\" autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" autofocus>\n<br/>\n<label for=\"phrase\">Pass phrase</label>\n<br/>\n<input type=\"password\" id=\"phrase\" name=\"phrase\" autocomplete=\"current-password\">\n<br/>\n<input type=\"hidden\" name=\"next\" value=\"{}\">\n<button type=\"submit\">Submit</button>\n</form>\n",
            html_escape(next)
        ),
    )
}

pub(crate) fn html_response(status: StatusCode, body: impl Into<axum::body::Body>) -> Response {
    let mut resp = (status, body.into()).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// A plain-text gate answer, marked no-store.
pub(crate) fn plain_response(status: StatusCode, text: &'static str) -> Response {
    let mut resp = (status, text).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// `__Host-` needs Secure, Path=/ and no Domain — exactly what is set
/// here under `secure` (the name then carries the prefix).
pub(crate) fn session_cookie_header(token: &str, ttl: Duration, secure: bool) -> String {
    let mut s = format!(
        "{}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        session_cookie_name(secure),
        ttl.as_secs()
    );
    if secure {
        s.push_str("; Secure");
    }
    s
}

pub(crate) fn clear_cookie_header(secure: bool) -> String {
    let mut s = format!(
        "{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
        session_cookie_name(secure)
    );
    if secure {
        s.push_str("; Secure");
    }
    s
}

/// The client IP: `CF-Connecting-IP` when the request's edge authentication
/// trusts it (a matching edge header, or — without an edge secret file — a
/// loopback peer such as a local cloudflared) and it parses, else the TCP
/// peer. More than one
/// `CF-Connecting-IP` value is ambiguous and fails closed to the peer.
/// The parsed IP is canonicalized so an IPv4-mapped IPv6 header folds to
/// plain IPv4 everywhere the address is used.
fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    edge_trusted: bool,
) -> Option<std::net::IpAddr> {
    let peer_ip = peer.map(|a| a.ip().to_canonical());
    if edge_trusted {
        let mut values = headers.get_all("CF-Connecting-IP").iter();
        if let Some(v) = values.next()
            && values.next().is_none()
            && let Ok(s) = v.to_str()
            && let Ok(ip) = s.trim().parse::<std::net::IpAddr>()
        {
            return Some(ip.to_canonical());
        }
    }
    peer_ip
}

pub(crate) fn client_key(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    edge_trusted: bool,
) -> String {
    client_ip(headers, peer, edge_trusted)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// The rate-limit key for a request: the same IP source as `client_key`
/// (`CF-Connecting-IP` only when edge authentication trusts it; canonicalized, so an
/// IPv4-mapped IPv6 address is a plain IPv4 key), except IPv6 addresses
/// share one key per /64 network.
pub(crate) fn rate_limit_key(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    edge_trusted: bool,
) -> String {
    match client_ip(headers, peer, edge_trusted).map(|i| i.to_canonical()) {
        Some(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Some(std::net::IpAddr::V6(v6)) => {
            let mut segs = v6.segments();
            for s in &mut segs[4..] {
                *s = 0;
            }
            format!("{}/64", std::net::Ipv6Addr::from(segs))
        }
        None => "unknown".to_string(),
    }
}

/// True if a POST came from another site, per Sec-Fetch-Site or Origin; a
/// request carrying neither fails closed (treated as cross-site).
/// When `secure` (cookie_secure), the Origin scheme must be https; plain
/// http deployments also accept http.
pub(crate) fn cross_site(headers: &HeaderMap, secure: bool) -> bool {
    let mut sites = headers.get_all("sec-fetch-site").iter();
    if let Some(v) = sites.next() {
        // Multiple or non-UTF-8 values cannot be trusted: fail closed.
        if sites.next().is_some() {
            return true;
        }
        let Ok(v) = v.to_str() else { return true };
        return !(v.trim().eq_ignore_ascii_case("same-origin")
            || v.trim().eq_ignore_ascii_case("none"));
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return true;
        }
        let Ok(origin) = origin.to_str() else {
            return true;
        };
        // get() seeing the single Host value relies on `validate_host`
        // having already rejected missing and duplicate Host headers.
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return match origin.parse::<Uri>() {
            Ok(u) => {
                let scheme_ok = match u.scheme_str() {
                    Some(s) => {
                        s.eq_ignore_ascii_case("https")
                            || (!secure && s.eq_ignore_ascii_case("http"))
                    }
                    None => false,
                };
                // Anything after the authority — a path, query or fragment
                // — makes the Origin non-canonical: fail closed. http::Uri
                // normalizes a bare authority to path "/", so inspect the
                // raw text after "//" instead.
                let bare = origin
                    .find("://")
                    .is_some_and(|i| !origin[i + 3..].contains(['/', '?', '#']));
                // Same-site means same (host, port): the Origin's scheme
                // supplies its default port (https 443, http 80 — only
                // scheme_ok origins reach this comparison) for whichever
                // side omitted it.
                let default_port = if u
                    .scheme_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("https"))
                {
                    443
                } else {
                    80
                };
                let same_site = match (
                    u.authority()
                        .filter(|a| valid_authority(a.as_str()))
                        .and_then(|a| authority_parts(a.as_str())),
                    authority_parts(host.trim()),
                ) {
                    (Some((ah, ap)), Some((hh, hp))) => {
                        same_host(ah, hh)
                            && ap.unwrap_or(default_port) == hp.unwrap_or(default_port)
                    }
                    _ => false,
                };
                !scheme_ok || !bare || !same_site
            }
            Err(_) => true,
        };
    }
    true
}

/// Split "host", "host:port" or "[v6]:port" into (host text, port).
/// Used by cross_site, which compares the already-validated Host header
/// with an Origin's authority — both are well-formed by then.
fn authority_parts(s: &str) -> Option<(&str, Option<u16>)> {
    let port = |p: &str| valid_port(p).then(|| p.parse::<u16>().ok()).flatten();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        return match rest.strip_prefix(':') {
            Some(p) => Some((host, Some(port(p)?))),
            None if rest.is_empty() => Some((host, None)),
            None => None,
        };
    }
    match s.split_once(':') {
        Some((h, p)) => Some((h, Some(port(p)?))),
        None => Some((s, None)),
    }
}

/// Same host? Two IPv6 literals compare by address (non-canonical forms
/// are equal), anything else compares by text.
fn same_host(a: &str, b: &str) -> bool {
    match (a.parse::<Ipv6Addr>(), b.parse::<Ipv6Addr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Remove hop-by-hop headers: `Connection`, the names it lists, and a fixed set.
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let mut names: Vec<header::HeaderName> = Vec::new();
    for hv in headers.get_all(header::CONNECTION).iter() {
        // Parse as raw bytes: an obs-text token makes the whole value
        // non-UTF-8, but must not hide the other tokens.
        for token in hv.as_bytes().split(|b| *b == b',') {
            let mut t = token;
            while let Some((&b, rest)) = t.split_first()
                && b.is_ascii_whitespace()
            {
                t = rest;
            }
            while let Some((&b, rest)) = t.split_last()
                && b.is_ascii_whitespace()
            {
                t = rest;
            }
            if let Ok(name) = header::HeaderName::from_bytes(t) {
                // Host and Content-Length are request framing, never
                // hop-by-hop: a client cannot strip them via Connection.
                if !name.as_str().eq_ignore_ascii_case("host")
                    && !name.as_str().eq_ignore_ascii_case("content-length")
                {
                    names.push(name);
                }
            }
        }
    }
    for fixed in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
    ] {
        names.push(header::HeaderName::from_static(fixed));
    }
    for name in names {
        headers.remove(&name);
    }
}

/// Remove every header a client could use to lie about forwarding or its
/// address: anything whose name starts `x-forwarded-`, plus a denylist of
/// vendor client-IP headers. `CF-Connecting-IP` goes unconditionally —
/// upstreams must use the gate's stamped `X-Forwarded-For`, never the
/// client's own header.
pub(crate) fn strip_forwarding_headers(headers: &mut HeaderMap) {
    const DENYLIST: &[&str] = &[
        "forwarded",
        "x-real-ip",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "cf-pseudo-ipv4",
        "true-client-ip",
        "x-client-ip",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "x-original-forwarded-for",
        "client-ip",
        "x-originating-ip",
        "x-remote-ip",
        "x-remote-addr",
        "x-envoy-external-address",
        "x-url-scheme",
        "front-end-https",
        "x-host",
        "x-original-host",
        "cf-visitor",
        "x-original-url",
        "x-rewrite-url",
        EDGE_AUTH_HEADER,
    ];
    let names: Vec<header::HeaderName> = headers
        .keys()
        .filter(|n| n.as_str().starts_with("x-forwarded-") || DENYLIST.contains(&n.as_str()))
        .cloned()
        .collect();
    for name in names {
        headers.remove(&name);
    }
}

/// True if the request carries exactly one syntactically valid Host header
/// (an authority without userinfo, and a numeric port when one is given).
/// When the request URI is absolute-form its authority must match the Host
/// value case-insensitively, so the gate and upstream never disagree about
/// which host a request targets.
pub(crate) fn valid_host(headers: &HeaderMap, uri: &Uri) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    let Ok(host) = host.to_str() else {
        return false;
    };
    if !valid_authority(host) {
        return false;
    }
    if let Some(a) = uri.authority()
        && !a.as_str().eq_ignore_ascii_case(host)
    {
        return false;
    }
    true
}

/// True if `s` is a usable HTTP authority: parses as `Authority`, has no
/// userinfo and a non-empty host, uses brackets only around a valid IPv6
/// literal, and ends in a bare-digit u16 port when a port is given.
pub(crate) fn valid_authority(s: &str) -> bool {
    if s.is_empty() || s.contains('@') {
        return false;
    }
    let Ok(authority) = s.parse::<Authority>() else {
        return false;
    };
    if authority.host().is_empty() {
        return false;
    }
    if let Some(rest) = s.strip_prefix('[') {
        // Bracketed form is "[v6]" optionally followed by ":port"; the
        // bracket contents must parse as an IPv6 literal.
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        if v6.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        match after.strip_prefix(':') {
            Some(port) => valid_port(port),
            None => after.is_empty(),
        }
    } else {
        if s.contains(['[', ']']) {
            return false;
        }
        match s.split_once(':') {
            Some((_, port)) => valid_port(port),
            None => true,
        }
    }
}

/// "+80" parses as u16 but is not a port a server can listen on; only
/// bare digits are accepted.
fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Days from the Unix epoch → (year, month, day), civil-from-days
/// (H. Hinnant). Works across the whole i64 day range.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.wrapping_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, d as u32)
}

/// Format `secs` (seconds since the Unix epoch) as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC). Never panics: out-of-range inputs still format, with a wide year.
pub(crate) fn rfc3339_secs(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Format `days` (days since the Unix epoch) as `YYYY-MM-DD`. Never
/// panics: inputs above the days-in-u64-seconds ceiling clamp to it
/// (the domain is days derived from u64 seconds, like `rfc3339_secs`),
/// so the i64 cast can never wrap.
pub(crate) fn ymd(days: u64) -> String {
    let (y, m, d) = civil_from_days(days.min(u64::MAX / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Format as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub(crate) fn rfc3339(t: SystemTime) -> String {
    rfc3339_secs(t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
}

/// `msg` prefixed with the UTC timestamp stamp used on every log line.
fn stamp(t: SystemTime, msg: &str) -> String {
    format!("{} {msg}", rfc3339(t))
}

/// One timestamped stderr line; write errors are ignored (logging must
/// never take the server down).
pub fn log_err(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", stamp(SystemTime::now(), msg));
}

/// When set, [`log_warn`] prints warnings untimestamped — for CLI
/// commands, whose output stays free of the serve log prefix.
static PLAIN_WARNINGS: AtomicBool = AtomicBool::new(false);

/// Make crate warnings print without the RFC 3339 timestamp prefix
/// (plain `eprintln!` for CLI commands; `serve` keeps stamped lines).
pub fn set_plain_warnings(on: bool) {
    PLAIN_WARNINGS.store(on, Ordering::Relaxed);
}

/// A warning line: plain on stderr for CLI commands once
/// [`set_plain_warnings`] is set, timestamped via [`log_err`] otherwise.
pub(crate) fn log_warn(msg: &str) {
    if PLAIN_WARNINGS.load(Ordering::Relaxed) {
        eprintln!("{msg}");
    } else {
        log_err(msg);
    }
}

/// One timestamped stdout line; write errors are ignored.
pub fn log_out(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", stamp(SystemTime::now(), msg));
}

/// `Mutex::lock` that recovers a poisoned lock instead of panicking.
/// Guarded state is plain maps/counters whose invariants hold between
/// statements, so a panic elsewhere must not take the server down.
pub(crate) trait LockExt<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> LockExt<T> for std::sync::Mutex<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Rate-limits repeated stderr lines: the first message prints, then at
/// most one per interval, reporting how many similar ones were suppressed.
pub(crate) struct LogThrottle {
    interval: Duration,
    state: Mutex<(Option<Instant>, u64)>,
}

impl LogThrottle {
    pub(crate) const fn new(interval: Duration) -> Self {
        LogThrottle {
            interval,
            state: Mutex::new((None, 0)),
        }
    }

    /// The line to print at `now`, or None if this call is suppressed. A
    /// line printed after a suppressed burst reports the count.
    fn line_at(&self, now: Instant, msg: &str) -> Option<String> {
        let mut state = self.state.lock_or_recover();
        let (last, suppressed) = &mut *state;
        if let Some(t) = last
            && now.duration_since(*t) < self.interval
        {
            *suppressed += 1;
            return None;
        }
        let n = std::mem::take(suppressed);
        *last = Some(now);
        Some(if n > 0 {
            format!("{msg} ({n} similar messages suppressed)")
        } else {
            msg.to_string()
        })
    }

    /// Print `msg` to stderr, throttled.
    pub(crate) fn log(&self, msg: &str) {
        if let Some(line) = self.line_at(Instant::now(), msg) {
            log_err(&line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_cases() {
        let at = |s| rfc3339(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(at(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(
            stamp(UNIX_EPOCH + Duration::from_secs(1_700_000_000), "hello"),
            "2023-11-14T22:13:20Z hello"
        );
    }

    fn headers_with_cookies(vals: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in vals {
            h.append(header::COOKIE, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn strip_only_cookie() {
        let mut h = headers_with_cookies(&["wsb_session=abc"]);
        strip_session_cookie(&mut h);
        assert!(h.get(header::COOKIE).is_none());
    }

    #[test]
    fn strip_first_cookie() {
        let mut h = headers_with_cookies(&["wsb_session=abc; a=1; b=2"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1; b=2");
    }

    #[test]
    fn strip_middle_cookie() {
        let mut h = headers_with_cookies(&["a=1; wsb_session=abc; b=2"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1; b=2");
    }

    #[test]
    fn strip_last_cookie() {
        let mut h = headers_with_cookies(&["a=1; b=2; wsb_session=abc"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1; b=2");
    }

    #[test]
    fn strip_multiple_cookie_headers() {
        let mut h = headers_with_cookies(&["a=1; wsb_session=abc", "b=2"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1; b=2");
    }

    #[test]
    fn strip_both_cookie_names() {
        // Both names strip regardless of which is configured.
        let mut h = headers_with_cookies(&["__Host-wsb_session=abc; a=1; wsb_session=x"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1");
    }

    #[test]
    fn keep_similarly_named_cookie() {
        let mut h = headers_with_cookies(&["wsb_session2=keep; wsb_session=drop"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "wsb_session2=keep");
        let mut h = headers_with_cookies(&["Host-wsb_session=keep"]);
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "Host-wsb_session=keep");
    }

    #[test]
    fn non_utf8_cookie_header_keeps_its_cookies() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"a=1; wsb_session=x; b=\xff").unwrap(),
        );
        strip_session_cookie(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap().as_bytes(), b"a=1; b=\xff");
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"wsb_session=x; \xff").unwrap(),
        );
        strip_session_cookie(&mut h);
        assert!(h.get(header::COOKIE).is_some(), "nameless part kept");
    }

    #[test]
    fn session_token_extraction() {
        // obs-text in a sibling cookie does not hide the session token.
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"app=\xff; wsb_session=tok").unwrap(),
        );
        assert_eq!(session_tokens(&h, SESSION_COOKIE), ["tok"]);
        // Only the configured name is read: a tossed cookie under the
        // other name yields nothing.
        assert_eq!(
            session_tokens(&h, HOST_SESSION_COOKIE),
            Vec::<String>::new()
        );
        // Several wsb_session cookies all come back, in order.
        let h = headers_with_cookies(&["a=1; wsb_session=x", "wsb_session=y; b=2"]);
        assert_eq!(session_tokens(&h, SESSION_COOKIE), ["x", "y"]);
        // A non-UTF-8 value is skipped; name matching is on raw bytes.
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"wsb_session=\xff; wsb_session2=z; wsb_session=ok").unwrap(),
        );
        assert_eq!(session_tokens(&h, SESSION_COOKIE), ["ok"]);
        assert!(session_tokens(&HeaderMap::new(), SESSION_COOKIE).is_empty());
    }

    #[test]
    fn sanitize_next_cases() {
        assert_eq!(sanitize_next("/a?b=1"), "/a?b=1");
        assert_eq!(sanitize_next("//evil.com"), "/");
        assert_eq!(sanitize_next("/\\evil"), "/");
        assert_eq!(sanitize_next("http://x"), "/");
        assert_eq!(sanitize_next(""), "/");
        assert_eq!(sanitize_next("/__wsb/login"), "/");
        // A query or fragment cannot hide a reserved path segment, and a
        // reserved-looking query value is harmless.
        assert_eq!(sanitize_next("/__wsb?x=1"), "/");
        assert_eq!(sanitize_next("/a/__wsb#frag"), "/");
        assert_eq!(sanitize_next("/%5f%5fwsb?a=1"), "/");
        assert_eq!(sanitize_next("/page?q=%25252525"), "/page?q=%25252525");
        assert_eq!(sanitize_next("/search?ref=/__wsb"), "/search?ref=/__wsb");
        assert_eq!(sanitize_next("/a\nb"), "/");
        assert_eq!(sanitize_next("/%C3%A9"), "/%C3%A9", "encoded form stays");
        assert_eq!(sanitize_next("/é"), "/");
        assert_eq!(sanitize_next("/foo bar"), "/");
        let long = format!("/{}", "x".repeat(2048));
        assert_eq!(sanitize_next(&long), "/");
        let just = format!("/{}", "x".repeat(2047));
        assert_eq!(sanitize_next(&just), just);
    }

    #[test]
    fn html_escape_cases() {
        assert_eq!(html_escape("a&<b>\"'c"), "a&amp;&lt;b&gt;&quot;&#39;c");
    }

    #[test]
    fn login_page_front_message() {
        let page = login_page("Site Description Here", None, "/");
        let front = page.find("<p>Site Description Here</p>").unwrap();
        let form = page.find("<form").unwrap();
        assert!(front < form, "{page}");

        // The shared shell edges.
        assert!(
            page.starts_with("<!DOCTYPE html>\n<html>\n<head>"),
            "{page}"
        );
        assert!(page.contains("<title>Login</title>"), "{page}");
        assert!(page.ends_with("</body>\n</html>\n"), "{page}");

        let page = login_page("<b>A&B</b>", Some("nope"), "/x");
        assert!(
            page.contains("<p>&lt;b&gt;A&amp;B&lt;/b&gt;</p>\n<p>nope</p>\n<form"),
            "{page}"
        );

        let page = login_page("", None, "/");
        assert!(!page.contains("<p>"), "{page}");
        assert!(page.contains("<form"), "{page}");
    }

    #[test]
    fn rewrite_cache_control_cases() {
        let case = |input: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = input {
                h.insert(header::CACHE_CONTROL, HeaderValue::from_str(v).unwrap());
            }
            h.insert("cdn-cache-control", HeaderValue::from_static("max-age=600"));
            h.insert(
                "cloudflare-cdn-cache-control",
                HeaderValue::from_static("max-age=600"),
            );
            h.insert("surrogate-control", HeaderValue::from_static("max-age=600"));
            rewrite_cache_control(&mut h);
            assert!(h.get("cdn-cache-control").is_none());
            assert!(h.get("cloudflare-cdn-cache-control").is_none());
            assert!(h.get("surrogate-control").is_none());
            h.get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(case(None), "private");
        assert_eq!(case(Some("public, max-age=300")), "private, max-age=300");
        assert_eq!(case(Some("s-maxage=60, max-age=10")), "private, max-age=10");
        assert_eq!(case(Some("no-store")), "private, no-store");
        assert_eq!(case(Some("PUBLIC, proxy-revalidate")), "private");
        assert_eq!(case(Some("private, max-age=1")), "private, max-age=1");
        // Commas inside quoted strings do not split directives.
        assert_eq!(
            case(Some("private=\"a, b\", max-age=60")),
            "private, max-age=60"
        );
        assert_eq!(
            case(Some("public, no-cache=\"x, y\"")),
            "private, no-cache=\"x, y\""
        );
        assert_eq!(
            case(Some("no-cache=\"a\\\",b\", max-age=5")),
            "private, no-cache=\"a\\\",b\", max-age=5"
        );
        // An unclosed quote drops that whole value.
        assert_eq!(case(Some("x=\"a, public, s-maxage=3600")), "private");
        {
            let mut h = HeaderMap::new();
            h.append(header::CACHE_CONTROL, HeaderValue::from_static("max-age=9"));
            h.append(
                header::CACHE_CONTROL,
                HeaderValue::from_static("x=\"unclosed"),
            );
            rewrite_cache_control(&mut h);
            assert_eq!(
                h.get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
                "private, max-age=9"
            );
        }
    }

    #[test]
    fn session_cookie_headers_use_configured_name() {
        let plain = session_cookie_header("tok", Duration::from_secs(60), false);
        assert!(plain.starts_with("wsb_session=tok"), "{plain}");
        assert!(!plain.contains("Secure"), "{plain}");
        let host = session_cookie_header("tok", Duration::from_secs(60), true);
        assert!(host.starts_with("__Host-wsb_session=tok"), "{host}");
        assert!(host.contains("Secure"), "{host}");
        // `__Host-` forbids a Domain attribute on the cookie that sets it.
        assert!(!host.contains("Domain"), "{host}");
        assert!(host.contains("Path=/"), "{host}");
        assert!(clear_cookie_header(true).starts_with("__Host-wsb_session="));
        assert!(clear_cookie_header(false).starts_with("wsb_session="));
    }

    #[test]
    fn set_cookie_name_matching() {
        // Upstream Set-Cookie for either session name is dropped.
        assert!(sets_session_cookie(b"wsb_session=x; Path=/"));
        assert!(sets_session_cookie(b"__Host-wsb_session=x; Path=/"));
        assert!(sets_session_cookie(b" wsb_session =x"));
        assert!(!sets_session_cookie(b"wsb_session2=x"));
        assert!(!sets_session_cookie(b"Host-wsb_session=x"));
        // Non-UTF-8 (obs-text) bytes in the value do not hide the name.
        assert!(sets_session_cookie(b"wsb_session=x; a=\xff"));
        assert!(!sets_session_cookie(b"other=\xff"));
    }

    #[test]
    fn authority_parts_cases() {
        // An invalid port rejects the whole authority, not just the port.
        assert_eq!(authority_parts("example.com:+443"), None);
        assert_eq!(authority_parts("[::1]:+80"), None);
        assert_eq!(
            authority_parts("example.com:443"),
            Some(("example.com", Some(443)))
        );
        assert_eq!(authority_parts("example.com"), Some(("example.com", None)));
        assert_eq!(authority_parts("[::1]"), Some(("::1", None)));
        assert_eq!(authority_parts("[::1]:80"), Some(("::1", Some(80))));
    }

    #[test]
    fn cross_site_cases() {
        let h = |pairs: &[(&str, &str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.insert(
                    k.parse::<header::HeaderName>().unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            m
        };
        assert!(!cross_site(&h(&[("sec-fetch-site", "same-origin")]), false));
        assert!(!cross_site(&h(&[("sec-fetch-site", "none")]), false));
        assert!(cross_site(&h(&[("sec-fetch-site", "cross-site")]), false));
        assert!(cross_site(&h(&[("sec-fetch-site", "same-site")]), false));
        assert!(!cross_site(
            &h(&[("origin", "http://example.com"), ("host", "example.com")]),
            false
        ));
        assert!(!cross_site(
            &h(&[
                ("origin", "http://Example.com:8443"),
                ("host", "example.com:8443")
            ]),
            false
        ));
        // Default ports compare equal either way; a non-default port is
        // cross-site. The Origin's scheme supplies the default.
        assert!(!cross_site(
            &h(&[
                ("origin", "https://example.com"),
                ("host", "example.com:443")
            ]),
            true
        ));
        assert!(!cross_site(
            &h(&[
                ("origin", "https://example.com:443"),
                ("host", "example.com")
            ]),
            true
        ));
        assert!(cross_site(
            &h(&[
                ("origin", "https://example.com"),
                ("host", "example.com:8443")
            ]),
            true
        ));
        assert!(cross_site(
            &h(&[
                ("origin", "https://example.com:443"),
                ("host", "example.com:80")
            ]),
            true
        ));
        assert!(!cross_site(
            &h(&[("origin", "http://example.com"), ("host", "example.com:80")]),
            false
        ));
        assert!(cross_site(
            &h(&[
                ("origin", "http://example.com:443"),
                ("host", "example.com")
            ]),
            false
        ));
        assert!(cross_site(
            &h(&[("origin", "http://evil.example"), ("host", "example.com")]),
            false
        ));
        assert!(cross_site(
            &h(&[("origin", "null"), ("host", "example.com")]),
            false
        ));
        assert!(cross_site(
            &h(&[("origin", "http://nohost.example")]),
            false
        ));
        // Anything after the authority in the Origin is cross-site.
        for tail in ["/", "/path", "?q=1", "#frag"] {
            assert!(
                cross_site(
                    &h(&[
                        ("origin", &format!("https://example.com{tail}")),
                        ("host", "example.com")
                    ]),
                    true
                ),
                "{tail}"
            );
        }
        // Malformed authorities are cross-site: a signed port parses as
        // u16 but fails valid_port, and userinfo fails valid_authority.
        assert!(cross_site(
            &h(&[
                ("origin", "https://example.com:+443"),
                ("host", "example.com")
            ]),
            true
        ));
        assert!(cross_site(
            &h(&[
                ("origin", "https://user@example.com"),
                ("host", "example.com")
            ]),
            true
        ));
        // Equivalent non-canonical IPv6 literals are same-site.
        assert!(!cross_site(
            &h(&[
                ("origin", "http://[::1]:8080"),
                ("host", "[0:0:0:0:0:0:0:1]:8080")
            ]),
            false
        ));
        assert!(cross_site(&h(&[]), false));
        assert!(cross_site(&h(&[("host", "example.com")]), true));
        // Secure (https) deployment: an http Origin is cross-site.
        assert!(!cross_site(
            &h(&[("origin", "https://example.com"), ("host", "example.com")]),
            true
        ));
        assert!(cross_site(
            &h(&[("origin", "http://example.com"), ("host", "example.com")]),
            true
        ));

        // Repeated headers fail closed even if the first looks fine.
        let mut m = HeaderMap::new();
        m.append("sec-fetch-site", HeaderValue::from_static("same-origin"));
        m.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(cross_site(&m, false));
        let mut m = HeaderMap::new();
        m.append("origin", HeaderValue::from_static("http://example.com"));
        m.append("origin", HeaderValue::from_static("http://evil.example"));
        m.append("host", HeaderValue::from_static("example.com"));
        assert!(cross_site(&m, false));
        // A non-UTF-8 value fails closed too.
        let mut m = HeaderMap::new();
        m.append("sec-fetch-site", HeaderValue::from_bytes(b"\xff").unwrap());
        assert!(cross_site(&m, false));
        let mut m = HeaderMap::new();
        m.append(
            "origin",
            HeaderValue::from_bytes(b"http://example.com\xff").unwrap(),
        );
        m.append("host", HeaderValue::from_static("example.com"));
        assert!(cross_site(&m, false));
    }

    #[test]
    fn client_key_requires_ip_header() {
        // Loopback peer: the header is trusted, so garbage falls back
        // to the peer and a valid value wins.
        let peer = "127.0.0.1:1234".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("not an ip"));
        assert_eq!(client_key(&h, Some(peer), true), "127.0.0.1");
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static(" 203.0.113.5 "),
        );
        assert_eq!(client_key(&h, Some(peer), true), "203.0.113.5");
    }

    #[test]
    fn rate_limit_key_cases() {
        let h = HeaderMap::new();
        // IPv4 stays exact; IPv6 collapses to its /64 network.
        let v4: SocketAddr = "203.0.113.5:1234".parse().unwrap();
        assert_eq!(rate_limit_key(&h, Some(v4), false), "203.0.113.5");
        let v6a: SocketAddr = "[2001:db8:1:2::aaaa]:1".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8:1:2::bbbb]:2".parse().unwrap();
        assert_eq!(rate_limit_key(&h, Some(v6a), false), "2001:db8:1:2::/64");
        assert_eq!(rate_limit_key(&h, Some(v6b), false), "2001:db8:1:2::/64");
        let v6c: SocketAddr = "[2001:db8:1:3::1]:1".parse().unwrap();
        assert_eq!(rate_limit_key(&h, Some(v6c), false), "2001:db8:1:3::/64");
        // IPv4-mapped IPv6 is a plain IPv4 key.
        let mapped: SocketAddr = "[::ffff:203.0.113.5]:80".parse().unwrap();
        assert_eq!(rate_limit_key(&h, Some(mapped), false), "203.0.113.5");
        // CF-Connecting-IP is used when present, canonicalized too —
        // but only from a loopback peer.
        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("::ffff:203.0.113.5"),
        );
        assert_eq!(rate_limit_key(&h, Some(loopback), true), "203.0.113.5");
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("2001:0DB8:0001:0002::99"),
        );
        assert_eq!(
            rate_limit_key(&h, Some(loopback), true),
            "2001:db8:1:2::/64"
        );
        assert_eq!(rate_limit_key(&HeaderMap::new(), None, false), "unknown");
    }

    #[test]
    fn cf_connecting_ip_only_from_loopback() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.7"));
        // A non-loopback peer cannot set the header: its own IP is used.
        let public: SocketAddr = "9.9.9.9:1234".parse().unwrap();
        assert_eq!(client_key(&h, Some(public), false), "9.9.9.9");
        assert_eq!(rate_limit_key(&h, Some(public), false), "9.9.9.9");
        // Loopback peers (v4, v6, v4-mapped-v6) trust the header.
        let v4loop: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(client_key(&h, Some(v4loop), true), "203.0.113.7");
        let v6loop: SocketAddr = "[::1]:1234".parse().unwrap();
        assert_eq!(client_key(&h, Some(v6loop), true), "203.0.113.7");
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:1234".parse().unwrap();
        assert_eq!(client_key(&h, Some(mapped), true), "203.0.113.7");
        // A public IPv6 peer is rate-limited by its own /64, not the header.
        let v6: SocketAddr = "[2001:db8::5]:1234".parse().unwrap();
        assert_eq!(rate_limit_key(&h, Some(v6), false), "2001:db8::/64");
        // No peer at all: no header trust, so the key is "unknown".
        assert_eq!(client_key(&h, None, false), "unknown");
        assert_eq!(rate_limit_key(&h, None, false), "unknown");
    }

    #[test]
    fn strip_forwarding_headers_cases() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-scheme", "https"),
            ("x-forwarded-ssl", "on"),
            ("forwarded", "for=1.2.3.4"),
            ("x-real-ip", "1.2.3.4"),
            ("cf-connecting-ip", "1.2.3.4"),
            ("true-client-ip", "1.2.3.4"),
            ("x-client-ip", "1.2.3.4"),
            ("x-cluster-client-ip", "1.2.3.4"),
            ("fastly-client-ip", "1.2.3.4"),
            ("x-original-forwarded-for", "1.2.3.4"),
            ("client-ip", "1.2.3.4"),
            ("x-original-host", "example.com"),
            ("cf-visitor", "{\"scheme\":\"https\"}"),
            ("x-original-url", "/a"),
            ("x-rewrite-url", "/b"),
            ("front-end-https", "on"),
            ("x-envoy-external-address", "1.2.3.4"),
            ("x-wsb-edge-auth", "s3cr3t"),
        ] {
            h.insert(k, HeaderValue::from_static(v));
        }
        h.insert("x-keep-me", HeaderValue::from_static("yes"));
        h.insert(header::HOST, HeaderValue::from_static("example.com"));
        h.insert(header::COOKIE, HeaderValue::from_static("a=1"));
        strip_forwarding_headers(&mut h);
        let mut left: Vec<String> = h.keys().map(|k| k.to_string()).collect();
        left.sort();
        assert_eq!(
            left,
            ["cookie", "host", "x-keep-me"],
            "only non-forwarding headers survive: {left:?}"
        );
    }

    #[test]
    fn strip_hop_by_hop_cases() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-echo"),
        );
        h.insert("x-echo", HeaderValue::from_static("drop me"));
        h.insert("x-keep-me", HeaderValue::from_static("yes"));
        strip_hop_by_hop(&mut h);
        assert!(!h.contains_key("x-echo"));
        assert!(!h.contains_key(header::CONNECTION));
        assert!(h.contains_key("x-keep-me"));
    }

    #[test]
    fn strip_hop_by_hop_obs_text_token() {
        // A non-UTF-8 token is skipped alone: it must not hide the
        // other listed names, and Host/Content-Length are never stripped.
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_bytes(b"x-garbage\xff, x-echo, host, content-length").unwrap(),
        );
        h.insert("x-echo", HeaderValue::from_static("drop me"));
        h.insert(header::HOST, HeaderValue::from_static("example.com"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        strip_hop_by_hop(&mut h);
        assert!(!h.contains_key("x-echo"));
        assert!(h.contains_key(header::HOST));
        assert!(h.contains_key(header::CONTENT_LENGTH));
    }

    #[test]
    fn client_ip_duplicate_cf_fails_closed() {
        let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let mut h = HeaderMap::new();
        h.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.1"));
        h.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.2"));
        // Two values are ambiguous: the peer wins rather than the first.
        assert_eq!(client_key(&h, Some(peer), true), "127.0.0.1");
        assert_eq!(rate_limit_key(&h, Some(peer), true), "127.0.0.1");
    }

    #[test]
    fn client_ip_header_canonicalized() {
        // client_key and rate_limit_key agree on IPv4-mapped IPv6 input.
        let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("::ffff:203.0.113.7"),
        );
        assert_eq!(client_key(&h, Some(peer), true), "203.0.113.7");
    }

    #[test]
    fn client_key_when_edge_trusted() {
        let public: SocketAddr = "9.9.9.9:1234".parse().unwrap();
        let mut h = HeaderMap::new();
        // A trusted CF-Connecting-IP is believed regardless of peer.
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(client_key(&h, Some(public), true), "203.0.113.7");
        assert_eq!(rate_limit_key(&h, Some(public), true), "203.0.113.7");
        assert_eq!(client_key(&h, None, true), "203.0.113.7");
        // Without edge trust the peer is used.
        assert_eq!(client_key(&h, Some(public), false), "9.9.9.9");
    }

    #[test]
    fn is_reserved_path_cases() {
        for p in [
            "/__wsb",
            "/__wsb/",
            "/__wsb/login",
            "/__WSB/login",
            "/%5F%5Fwsb/x",
            "/%5f%5FWSB",
            "//__wsb/x",
            "/a/../__wsb/login",
            "/a/__wsb",
            "/a\\__wsb",
            // Encoded separators (rounds of decoding): %2f, %5c.
            "/x%2f__wsb/login",
            "/x%2F__wsb",
            "/x%5c__wsb",
            "/x%5C__wsb",
            // Double- and triple-encoded: %25 decodes to %.
            "/%255f%255fwsb/x",
            "/x%252f__wsb",
            "/%25255f%25255fwsb",
            // A segment ending in an escape still decodes (i + 2 < len).
            "/x/%5f%5fwsb",
            "/__wsb%2f",
            // Needs a 5th decode round: fail closed.
            "/%2525255f%2525255fwsb",
        ] {
            assert!(is_reserved_path(p), "{p}");
        }
        for p in [
            "/__wsbx",
            "/x__wsb",
            "/a/b",
            "/",
            "/x",
            "/a%2fb",
            "/__wsbx%2f",
            "/x%2f__wsbx",
        ] {
            assert!(!is_reserved_path(p), "{p}");
        }
    }

    #[test]
    fn valid_host_cases() {
        let host = |v: &[u8]| {
            let mut h = HeaderMap::new();
            h.append(header::HOST, HeaderValue::from_bytes(v).unwrap());
            h
        };
        let uri: Uri = "/x".parse().unwrap();
        for ok in [
            "example.com",
            "example.com:8080",
            "example.com:080",
            "127.0.0.1:8080",
            "[::1]:8080",
            "[2001:db8::1]",
        ] {
            assert!(valid_host(&host(ok.as_bytes()), &uri), "{ok}");
        }
        assert!(!valid_host(&HeaderMap::new(), &uri), "missing");
        // Duplicate Host headers are ambiguous, identical or not.
        let mut two_same = host(b"example.com");
        two_same.append(header::HOST, HeaderValue::from_static("example.com"));
        assert!(!valid_host(&two_same, &uri));
        let mut two_diff = host(b"example.com");
        two_diff.append(header::HOST, HeaderValue::from_static("other.com"));
        assert!(!valid_host(&two_diff, &uri));
        for bad in [
            "",
            "user@example.com",
            "example.com:abc",
            "example.com:",
            "example.com:+80",
            "example.com:-1",
            "[::1]:+80",
            ":80",
            "[]",
            "[]:80",
            "a[b]c",
            "[::1]foo",
            "[::1]:",
            "[example.com]",
            "[::1",
            "a:b:c",
        ] {
            assert!(!valid_host(&host(bad.as_bytes()), &uri), "{bad}");
        }
        assert!(
            !valid_host(&host(b"example\xff.com"), &uri),
            "non-UTF-8 Host"
        );
        // Absolute-form URI: its authority must equal the Host value.
        let abs: Uri = "http://other.example/x".parse().unwrap();
        assert!(!valid_host(&host(b"example.com"), &abs));
        let abs: Uri = "http://Example.COM:8080/x".parse().unwrap();
        assert!(valid_host(&host(b"example.com:8080"), &abs));
    }

    #[test]
    fn valid_authority_cases() {
        for ok in [
            "example.com",
            "example.com:8080",
            "[::1]",
            "[::1]:80",
            "127.0.0.1:3000",
        ] {
            assert!(valid_authority(ok), "{ok}");
        }
        for bad in [
            "",
            ":80",
            "[]",
            "[]:80",
            "a[b]c",
            "[::1]foo",
            "[::1]:",
            "host:abc",
            "host:+80",
            "[example.com]",
            "user@host",
            "a:b:c",
        ] {
            assert!(!valid_authority(bad), "{bad}");
        }
    }

    #[test]
    fn rfc3339_and_ymd_never_panic() {
        // u64::MAX formats without panic; the year is wider than 4 digits
        // and printed in full.
        let s = rfc3339_secs(u64::MAX);
        assert!(s.ends_with('Z'), "{s}");
        let y: i64 = s.split('-').next().unwrap().parse().unwrap();
        assert!(y > 9999, "{s}");
        // Out-of-domain days clamp to the u64-seconds ceiling, never wrap.
        let d = ymd(u64::MAX);
        assert_eq!(d, ymd(u64::MAX / 86_400));
        assert!(!d.starts_with("1969"), "{d}");
        let d = ymd(1_000_000_000_000);
        let y: i64 = d.split('-').next().unwrap().parse().unwrap();
        assert!(y > 9999, "{d}");
        // Ordinary values stay right.
        assert_eq!(rfc3339_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(20_000), "2024-10-04");
    }

    #[test]
    fn log_throttle_windows() {
        let t = LogThrottle::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert_eq!(t.line_at(t0, "boom"), Some("boom".to_string()));
        // A burst inside the window is suppressed and counted.
        assert_eq!(t.line_at(t0 + Duration::from_secs(1), "boom"), None);
        assert_eq!(t.line_at(t0 + Duration::from_secs(2), "boom"), None);
        assert_eq!(
            t.line_at(t0 + Duration::from_secs(10), "boom"),
            Some("boom (2 similar messages suppressed)".to_string())
        );
        // The count resets after a printed line.
        assert_eq!(t.line_at(t0 + Duration::from_secs(11), "boom"), None);
        assert_eq!(
            t.line_at(t0 + Duration::from_secs(21), "boom"),
            Some("boom (1 similar messages suppressed)".to_string())
        );
    }
}
