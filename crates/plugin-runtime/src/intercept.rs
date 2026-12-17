use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::RuntimeHandle;
use crate::engine::HookAction;

const REDACTED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-super-properties",
];

pub fn spawn_proxy_server(
    addr: &str,
    handle: RuntimeHandle,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    thread::Builder::new()
        .name("phoenix-mod-proxy".to_string())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                let handle = handle.clone();
                let _ = thread::Builder::new()
                    .name("phoenix-mod-proxy-conn".to_string())
                    .spawn(move || handle_connection(stream, handle));
            }
        })?;
    Ok(local_addr)
}

fn handle_connection(client: TcpStream, handle: RuntimeHandle) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let Ok(read_half) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return;
    };

    let mut raw_headers: Vec<(String, String)> = Vec::new();
    let mut safe_headers = Map::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let h = line.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            let lower = key.to_ascii_lowercase();
            let safe_val = if REDACTED_HEADERS.iter().any(|r| lower == *r) {
                "[redacted]".to_string()
            } else {
                val.clone()
            };
            safe_headers.insert(lower, Value::String(safe_val));
            raw_headers.push((key, val));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, handle);
    } else {
        handle_http(
            client,
            &mut reader,
            method,
            target,
            version,
            raw_headers,
            safe_headers,
            handle,
        );
    }
}

fn parse_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some((h, p)) = target.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.trim_matches(['[', ']']).to_string(), port));
    }
    if target.is_empty() {
        return None;
    }
    Some((target.to_string(), default_port))
}

fn handle_connect(mut client: TcpStream, target: &str, handle: RuntimeHandle) {
    let Some((mut host, mut port)) = parse_host_port(target, 443) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    };

    let payload = serde_json::json!({
        "host": host,
        "port": port,
    });
    match handle.dispatch("net:connect".to_string(), payload) {
        Ok(HookAction::Drop) => {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        Ok(HookAction::Modify { payload }) => {
            if let Some(h) = payload.get("host").and_then(|v| v.as_str()) {
                host = h.to_string();
            }
            if let Some(p) = payload.get("port").and_then(|v| v.as_u64())
                && let Ok(p16) = u16::try_from(p)
            {
                port = p16;
            }
        }
        Ok(HookAction::Pass) | Err(_) => {}
    }

    let upstream = match TcpStream::connect((host.as_str(), port)) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);

    let (Ok(mut c_read), Ok(mut c_write)) = (client.try_clone(), client.try_clone()) else {
        return;
    };
    let (Ok(mut u_read), Ok(mut u_write)) = (upstream.try_clone(), upstream.try_clone()) else {
        return;
    };

    let t1 = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
}

fn forward_header_lines(raw_headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = raw_headers
        .iter()
        .filter(|(key, _)| {
            !key.eq_ignore_ascii_case("proxy-connection") && !key.eq_ignore_ascii_case("connection")
        })
        .cloned()
        .collect();
    headers.push(("Connection".into(), "close".into()));
    headers
}

fn request_head(method: &str, path: &str, version: &str, raw_headers: &[(String, String)]) -> Vec<u8> {
    let mut req = format!("{method} {path} {version}\r\n").into_bytes();
    for (key, value) in forward_header_lines(raw_headers) {
        req.extend_from_slice(key.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(value.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req
}

fn copy_exact(reader: &mut BufReader<TcpStream>, writer: &mut TcpStream, len: u64) -> io::Result<()> {
    let copied = io::copy(&mut reader.take(len), writer)?;
    if copied == len {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request body ended early"))
    }
}

fn copy_chunked_body(reader: &mut BufReader<TcpStream>, writer: &mut TcpStream) -> io::Result<()> {
    loop {
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunked body ended early"));
        }
        writer.write_all(&line)?;
        let text = String::from_utf8_lossy(&line);
        let size_text = text
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size > 64 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk too large"));
        }
        if size == 0 {
            loop {
                let mut trailer = Vec::new();
                if reader.read_until(b'\n', &mut trailer)? == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunked trailers ended early"));
                }
                writer.write_all(&trailer)?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    return Ok(());
                }
            }
        }
        copy_exact(reader, writer, size + 2)?;
    }
}

#[allow(clippy::too_many_arguments)]
fn forward_unhooked_http(
    mut client: TcpStream,
    reader: &mut BufReader<TcpStream>,
    method: &str,
    path: &str,
    version: &str,
    raw_headers: &[(String, String)],
    host: &str,
    port: u16,
    content_len: usize,
    chunked: bool,
) {
    let mut upstream = match TcpStream::connect((host, port)) {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    if upstream
        .write_all(&request_head(method, path, version, raw_headers))
        .is_err()
    {
        return;
    }
    let forwarded = if chunked {
        copy_chunked_body(reader, &mut upstream).map(|_| ())
    } else {
        copy_exact(reader, &mut upstream, content_len as u64)
    };
    if forwarded.is_err() {
        return;
    }
    let _ = io::copy(&mut upstream, &mut client);
}

#[allow(clippy::too_many_arguments)]
fn handle_http(
    mut client: TcpStream,
    reader: &mut BufReader<TcpStream>,
    method: &str,
    target: &str,
    version: &str,
    mut raw_headers: Vec<(String, String)>,
    safe_headers: Map<String, Value>,
    handle: RuntimeHandle,
) {
    let (host_port, mut path) = if let Some(rest) = target.strip_prefix("http://") {
        match rest.find('/') {
            Some(idx) => (rest[..idx].to_string(), rest[idx..].to_string()),
            None => (rest.to_string(), "/".to_string()),
        }
    } else {
        let host_hdr = raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        (host_hdr, target.to_string())
    };

    let Some((host, port)) = parse_host_port(&host_port, 80) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    };

    let content_len: usize = raw_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let chunked = raw_headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked")
    });
    const BUFFERED_BODY_MAX: usize = 4 * 1024 * 1024;
    if chunked || content_len > BUFFERED_BODY_MAX {
        forward_unhooked_http(
            client,
            reader,
            method,
            &path,
            version,
            &raw_headers,
            &host,
            port,
            content_len,
            chunked,
        );
        return;
    }
    let mut body = vec![0u8; content_len.min(BUFFERED_BODY_MAX)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        return;
    }
    const BODY_PREVIEW_MAX: usize = 256 * 1024;
    let body_preview = String::from_utf8_lossy(&body[..body.len().min(BODY_PREVIEW_MAX)]).to_string();
    let payload = serde_json::json!({
        "method": method,
        "url": target,
        "host": host,
        "port": port,
        "path": path,
        "headers": Value::Object(safe_headers),
        "body": body_preview,
        "body_truncated": body.len() > BODY_PREVIEW_MAX,
    });

    let mut extra_headers: BTreeMap<String, String> = BTreeMap::new();
    match handle.dispatch("http:request".to_string(), payload) {
        Ok(HookAction::Drop) => {
            let body = b"Blocked by phoenix-patcher plugin\n";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = client.write_all(resp.as_bytes());
            let _ = client.write_all(body);
            return;
        }
        Ok(HookAction::Modify { payload }) => {
            if let Some(p) = payload.get("path").and_then(|v| v.as_str()) {
                path = p.to_string();
            }
            if let Some(text) = payload.get("body").and_then(|v| v.as_str()) {
                body = text.as_bytes().to_vec();
            }
            if let Some(hdrs) = payload.get("add_headers").and_then(|v| v.as_object()) {
                for (k, v) in hdrs {
                    if let Some(s) = v.as_str() {
                        extra_headers.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        Ok(HookAction::Pass) | Err(_) => {}
    }

    let mut upstream = match TcpStream::connect((host.as_str(), port)) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };

    raw_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("proxy-connection"));
    let mut has_content_length = false;
    for (k, v) in raw_headers.iter_mut() {
        if k.eq_ignore_ascii_case("content-length") {
            *v = body.len().to_string();
            has_content_length = true;
        }
    }
    if !has_content_length && (!body.is_empty() || !method.eq_ignore_ascii_case("GET")) {
        raw_headers.push(("Content-Length".to_string(), body.len().to_string()));
    }
    for (k, v) in extra_headers {
        raw_headers.push((k, v));
    }

    if upstream
        .write_all(&request_head(method, &path, version, &raw_headers))
        .is_err()
    {
        return;
    }
    if !body.is_empty() && upstream.write_all(&body).is_err() {
        return;
    }

    let _ = io::copy(&mut upstream, &mut client);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn connect_drop_returns_403() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-proxy-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("blocker");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"blocker","name":"Blocker","version":"1.0.0","entry":"index.js","hooks":["http"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("net:connect", (ev) => {
                if (ev.host === "blocked.example") return { action: "drop" };
                return { action: "pass" };
            });
            "#,
        )
        .unwrap();

        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let addr = spawn_proxy_server("127.0.0.1:0", handle).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");

        let _ = fs::remove_dir_all(&dir);
    }

    fn proxy_test_handle() -> (std::path::PathBuf, RuntimeHandle) {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-proxy-pass-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        (dir, handle)
    }

    #[test]
    fn large_http_request_passes_through_untruncated() {
        let (dir, handle) = proxy_test_handle();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let mut raw = Vec::new();
            let mut byte = [0u8; 1];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                if stream.read_exact(&mut byte).is_err() {
                    return;
                }
                raw.push(byte[0]);
            }
            let header_text = String::from_utf8_lossy(&raw).to_string();
            let content_len = header_text
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_len];
            if stream.read_exact(&mut body).is_err() {
                return;
            }
            let _ = seen_tx.send((body.len(), body.last().copied()));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let proxy_addr = spawn_proxy_server("127.0.0.1:0", handle).unwrap();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        let len = 4 * 1024 * 1024 + 1;
        let head = format!(
            "POST http://{}/large HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr, len
        );
        client.write_all(head.as_bytes()).unwrap();
        let mut body = vec![b'x'; len];
        body[len - 1] = b'z';
        client.write_all(&body).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");
        assert_eq!(
            seen_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            (len, Some(b'z'))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_http_request_passes_through_unmodified() {
        let (dir, handle) = proxy_test_handle();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            while !raw.windows(5).any(|w| w == b"0\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let _ = seen_tx.send(raw);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let proxy_addr = spawn_proxy_server("127.0.0.1:0", handle).unwrap();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        let request = format!(
            "POST http://{}/chunked HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");
        let seen = seen_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(seen.windows(9).any(|w| w == b"4\r\nWiki\r\n"));
        assert!(seen.windows(10).any(|w| w == b"5\r\npedia\r\n"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_request_body_and_headers_can_be_modified() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-proxy-http-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("rewriter");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"rewriter","name":"Rewriter","version":"1.0.0","entry":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("http:request", (ev) => {
                if (ev.body === "original") {
                    return {
                        action: "modify",
                        payload: {
                            path: "/changed",
                            body: "modified",
                            add_headers: { "X-Phoenix-Test": "yes" }
                        }
                    };
                }
                return { action: "pass" };
            });
            "#,
        )
        .unwrap();

        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut byte = [0u8; 1];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                if stream.read_exact(&mut byte).is_err() {
                    return;
                }
                raw.push(byte[0]);
            }
            let header_text = String::from_utf8_lossy(&raw).to_string();
            let content_len = header_text
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_len];
            if stream.read_exact(&mut body).is_err() {
                return;
            }
            raw.extend_from_slice(&body);
            let _ = seen_tx.send(String::from_utf8_lossy(&raw).to_string());
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let proxy_addr = spawn_proxy_server("127.0.0.1:0", handle).unwrap();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        let request = format!(
            "POST http://{}/original HTTP/1.1\r\nHost: {}\r\nContent-Length: 8\r\nConnection: close\r\n\r\noriginal",
            upstream_addr, upstream_addr
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");

        let seen = seen_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream did not receive request");
        assert!(seen.starts_with("POST /changed "), "got: {seen}");
        assert!(seen.contains("X-Phoenix-Test: yes"), "got: {seen}");
        assert!(seen.contains("Content-Length: 8"), "got: {seen}");
        assert!(seen.ends_with("modified"), "got: {seen}");

        let _ = fs::remove_dir_all(&dir);
    }

}
