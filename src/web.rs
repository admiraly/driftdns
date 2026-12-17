use crate::sync::{Shared, Status};
use jiff::{Timestamp, tz::TimeZone};
use std::{
    fmt::Write as _,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

fn when(t: Option<Timestamp>) -> String {
    t.map(|t| t.to_zoned(TimeZone::system()).strftime("%F %T").to_string())
        .unwrap_or_else(|| "–".into())
}

fn page(st: &Status) -> String {
    let mut html = String::from(
        r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<title>driftdns</title>
<link rel="stylesheet" href="/style.css">
<main><header><h1>driftdns</h1>"#,
    );
    html.push_str(if st.checked.is_none() {
        r#"<span class="pill">Starting</span>"#
    } else if st.healthy {
        r#"<span class="pill ok">Up to date</span>"#
    } else {
        r#"<span class="pill bad">Failing</span>"#
    });
    if st.dry_run {
        html.push_str(r#"<span class="pill">Dry run</span>"#)
    }
    write!(
        html,
        r#"</header><p class="muted">Last check: {}</p>"#,
        when(st.checked)
    )
    .unwrap();
    for r in &st.rows {
        write!(html,r#"<section><div><strong>{}</strong> <span class="muted">{}</span></div><code>{}</code>"#,escape(&r.name),r.kind,if r.ip.is_empty(){"unknown".into()}else{escape(&r.ip)}).unwrap();
        if !r.error.is_empty() {
            write!(html, r#"<p class="error">{}</p>"#, escape(&r.error)).unwrap()
        }
        write!(
            html,
            r#"<p class="muted">Changed: {}</p></section>"#,
            when(r.changed)
        )
        .unwrap();
    }
    html.push_str("<h2>Events</h2><ul>");
    if st.events.is_empty() {
        html.push_str(r#"<li class="muted">No changes since start.</li>"#)
    }
    for e in &st.events {
        write!(
            html,
            "<li><time>{}</time> {}</li>",
            when(Some(e.time)),
            escape(&e.text)
        )
        .unwrap()
    }
    html.push_str("</ul></main></html>");
    html
}

fn allowed(host: &str) -> bool {
    host == "localhost"
        || host
            .strip_prefix("localhost:")
            .is_some_and(|s| s.parse::<u16>().is_ok())
        || host.parse::<SocketAddr>().is_ok()
        || host.parse::<IpAddr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
}

fn handle(mut stream: TcpStream, status: &Shared) -> io::Result<()> {
    let mut buf = [0; 8192];
    let mut used = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = stream.read(&mut buf[used..])?;
        if n == 0 {
            return Ok(());
        }
        let start = used.saturating_sub(3);
        used += n;
        if buf[start..used].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(&buf[..used]), Ok(httparse::Status::Complete(_))) {
        return Ok(());
    }
    let mut hosts = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let host = hosts
        .next()
        .and_then(|h| str::from_utf8(h.value).ok())
        .unwrap_or("");
    let snapshot = || status.lock().unwrap().clone();
    let plain = "text/plain; charset=utf-8";
    let (code, kind, body) = if !allowed(host) || hosts.next().is_some() {
        (
            "403 Forbidden",
            plain,
            "open this page by IP address\n".into(),
        )
    } else if !matches!(req.method, Some("GET" | "HEAD")) {
        (
            "405 Method Not Allowed",
            plain,
            "Method Not Allowed\n".into(),
        )
    } else {
        match req.path.unwrap_or("").split('?').next().unwrap() {
            "/" => ("200 OK", "text/html; charset=utf-8", page(&snapshot())),
            "/style.css" => (
                "200 OK",
                "text/css; charset=utf-8",
                include_str!("style.css").into(),
            ),
            "/status.json" => (
                "200 OK",
                "application/json",
                serde_json::to_string(&snapshot()).unwrap(),
            ),
            _ => ("404 Not Found", plain, "404 page not found\n".into()),
        }
    };
    let header = format!(
        "HTTP/1.1 {code}\r\nConnection: close\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    for mut bytes in [header.as_bytes(), body.as_bytes()] {
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            let n = stream.write(bytes)?;
            if n == 0 {
                return Ok(());
            }
            bytes = &bytes[n..];
        }
        if req.method == Some("HEAD") {
            break;
        }
    }
    Ok(())
}

pub fn serve(addr: SocketAddr, status: Shared) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let addr = listener.local_addr()?;
    // Bound concurrency and leave pending connections in the kernel backlog.
    for _ in 0..4 {
        let listener = listener.try_clone()?;
        let status = status.clone();
        thread::Builder::new().spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle(stream, &status);
                    }
                    Err(_) => thread::sleep(Duration::from_millis(100)),
                }
            }
        })?;
    }
    Ok(addr)
}
