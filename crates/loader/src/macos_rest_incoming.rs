//! macOS inbound plaintext response observation through rustls'
//! `Reader::into_first_chunk` seam. Observation is always non-blocking;
//! opt-in mutation can withhold partial plaintext in patcher-owned memory,
//! leaving rustls' queue empty so more TLS records are read, then collapse the
//! complete rewritten stream back into that queue before the client sees it.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use phoenix_elf_scanner::macho::arm64_refs_to_targets;
use phoenix_gateway::Mem;
use phoenix_plugin_runtime::engine::HookAction;

use crate::gateway::{branch_trampoline, patch_branch_hook, ProcImage};

const UNEXPECTED_EOF_MESSAGE: &[u8] = b"peer closed connection without sending TLS close_notify";
const MAX_BUFFERED_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_REWRITE_STREAM: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64 * 1024;
const MAX_PENDING_CONTEXTS_PER_CONN: usize = 16;
const CONTEXT_TTL: Duration = Duration::from_secs(30);
const RECEIVED_PLAINTEXT_OFFSET: usize = 0x50;

static INCOMING_ORIGINAL: OnceLock<usize> = OnceLock::new();
static RESPONSE_STATES: LazyLock<Mutex<HashMap<usize, ResponseState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static REQUEST_CONTEXTS: LazyLock<Mutex<HashMap<usize, VecDeque<PendingRequestContext>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LAST_CHUNKS: LazyLock<Mutex<HashMap<usize, LastChunk>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static WITHHELD_RESPONSES: LazyLock<Mutex<HashMap<usize, WithheldResponse>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static REST_DEBUG_ENABLED: OnceLock<bool> = OnceLock::new();
static REST_DEBUG_COUNT: AtomicUsize = AtomicUsize::new(0);

fn withheld_states() -> std::sync::MutexGuard<'static, HashMap<usize, WithheldResponse>> {
    WITHHELD_RESPONSES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn rest_debug() -> bool {
    *REST_DEBUG_ENABLED.get_or_init(|| std::env::var_os("PHOENIX_DEBUG_REST").is_some())
}

fn rest_debug_log(message: String) {
    if !rest_debug() || REST_DEBUG_COUNT.fetch_add(1, Ordering::AcqRel) >= 80 {
        return;
    }
    if let Some(handle) = crate::gateway::runtime_handle() {
        handle.push_log(format!("[gateway-debug] {message}"));
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PendingRequestContext {
    pub method: String,
    pub path: String,
    pub target: String,
    pub query: String,
    created: Instant,
}

#[derive(Debug)]
struct ResponseState {
    bytes: Vec<u8>,
    created: Instant,
}

#[derive(Debug)]
struct WithheldResponse {
    bytes: Vec<u8>,
    context: PendingRequestContext,
}

#[derive(Debug)]
struct LastChunk {
    ptr: usize,
    bytes: Vec<u8>,
    created: Instant,
}

#[derive(Clone, Copy, Debug)]
struct QueueEntryInfo {
    entry_addr: usize,
    cap: usize,
    ptr: usize,
    len: usize,
}

fn unique_chunk_bytes(conn: usize, ptr: usize, len: usize) -> Option<Vec<u8>> {
    // SAFETY: the caller only passes a live rustls plaintext slice.
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec();
    let Ok(mut chunks) = LAST_CHUNKS.lock() else {
        return Some(bytes);
    };
    let cutoff = Instant::now() - CONTEXT_TTL;
    chunks.retain(|_, last| last.created >= cutoff);
    let end = ptr.saturating_add(len);
    if let Some(last) = chunks.get(&conn) {
        let last_end = last.ptr.saturating_add(last.bytes.len());
        if ptr >= last.ptr && end <= last_end {
            let offset = ptr - last.ptr;
            if last.bytes.get(offset..offset + len) == Some(bytes.as_slice()) {
                return None;
            }
        }
    }
    chunks.insert(conn, LastChunk {
        ptr,
        bytes: bytes.clone(),
        created: Instant::now(),
    });
    Some(bytes)
}

#[derive(Clone, Debug, PartialEq)]
struct CompleteResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    rewritable: bool,
}

enum ResponseParse {
    Incomplete,
    Complete {
        response: CompleteResponse,
        consumed: usize,
    },
    Invalid,
}

enum ChunkedParse {
    Incomplete,
    Complete { body: Vec<u8>, consumed: usize },
    Invalid,
}

pub(crate) fn record_request_context(
    conn: usize,
    method: &str,
    path: &str,
    target: &str,
    query: &str,
) {
    if conn == 0 {
        return;
    }
    let Ok(mut contexts) = REQUEST_CONTEXTS.lock() else {
        return;
    };
    let cutoff = Instant::now() - CONTEXT_TTL;
    contexts.retain(|_, queue| {
        while queue.front().is_some_and(|item| item.created < cutoff) {
            queue.pop_front();
        }
        !queue.is_empty()
    });
    let queue = contexts.entry(conn).or_default();
    if queue.len() >= MAX_PENDING_CONTEXTS_PER_CONN {
        queue.pop_front();
    }
    queue.push_back(PendingRequestContext {
        method: method.to_string(),
        path: path.to_string(),
        target: target.to_string(),
        query: query.to_string(),
        created: Instant::now(),
    });
    rest_debug_log(format!("record request conn={conn:#x} {method} {path}"));
}

fn pop_request_context(conn: usize) -> Option<PendingRequestContext> {
    let mut contexts = REQUEST_CONTEXTS.lock().ok()?;
    let queue = contexts.get_mut(&conn)?;
    let item = queue.pop_front();
    if queue.is_empty() {
        contexts.remove(&conn);
    }
    item
}

fn peek_request_context(conn: usize) -> Option<PendingRequestContext> {
    let contexts = REQUEST_CONTEXTS.lock().ok()?;
    let item = contexts.get(&conn)?.front()?.clone();
    if item.created.elapsed() > CONTEXT_TTL {
        return None;
    }
    Some(item)
}

fn parse_chunked_body(data: &[u8]) -> ChunkedParse {
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        let Some(line_end) = memchr::memmem::find(&data[pos..], b"\r\n").map(|idx| pos + idx)
        else {
            return if data.len() - pos > 32 {
                ChunkedParse::Invalid
            } else {
                ChunkedParse::Incomplete
            };
        };
        if line_end == pos || line_end - pos > 24 {
            return ChunkedParse::Invalid;
        }
        let line = std::str::from_utf8(&data[pos..line_end]).unwrap_or("");
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return ChunkedParse::Invalid;
        };
        pos = line_end + 2;
        if size == 0 {
            if data.len() < pos + 2 {
                return ChunkedParse::Incomplete;
            }
            if data[pos..].starts_with(b"\r\n") {
                return ChunkedParse::Complete {
                    body,
                    consumed: pos + 2,
                };
            }
            let Some(trailer_end) =
                memchr::memmem::find(&data[pos..], b"\r\n\r\n").map(|idx| pos + idx)
            else {
                return if data.len() - pos > 8192 {
                    ChunkedParse::Invalid
                } else {
                    ChunkedParse::Incomplete
                };
            };
            return ChunkedParse::Complete {
                body,
                consumed: trailer_end + 4,
            };
        }
        if body.len().saturating_add(size) > MAX_BUFFERED_RESPONSE {
            return ChunkedParse::Invalid;
        }
        let end = match pos.checked_add(size) {
            Some(end) => end,
            None => return ChunkedParse::Invalid,
        };
        if data.len() < end + 2 {
            return ChunkedParse::Incomplete;
        }
        if &data[end..end + 2] != b"\r\n" {
            return ChunkedParse::Invalid;
        }
        body.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
}

fn try_decoded_body(headers: &[(String, String)], body: &[u8]) -> Option<Vec<u8>> {
    const MAX_DECODED_BODY: u64 = 4 * 1024 * 1024;
    let Some(encoding) = headers
        .iter()
        .find(|(name, _)| name == "content-encoding")
        .map(|(_, value)| value.trim().to_ascii_lowercase())
    else {
        return Some(body.to_vec());
    };
    if encoding.is_empty() || encoding == "identity" {
        return Some(body.to_vec());
    }
    use std::io::Read;
    let mut decoded = Vec::new();
    let result = match encoding.as_str() {
        "gzip" => flate2::read::GzDecoder::new(body)
            .take(MAX_DECODED_BODY + 1)
            .read_to_end(&mut decoded),
        "deflate" => flate2::read::ZlibDecoder::new(body)
            .take(MAX_DECODED_BODY + 1)
            .read_to_end(&mut decoded),
        "br" => brotli::Decompressor::new(body, 4096)
            .take(MAX_DECODED_BODY + 1)
            .read_to_end(&mut decoded),
        "zstd" => match zstd::stream::read::Decoder::new(body) {
            Ok(reader) => reader
                .take(MAX_DECODED_BODY + 1)
                .read_to_end(&mut decoded),
            Err(_) => return None,
        },
        _ => return None,
    };
    if result.is_err() || decoded.len() as u64 > MAX_DECODED_BODY {
        None
    } else {
        Some(decoded)
    }
}

fn decoded_body(headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    try_decoded_body(headers, body).unwrap_or_else(|| body.to_vec())
}

fn parse_http_response(buf: &[u8], method: &str) -> ResponseParse {
    if buf.len() < 5 {
        return if b"HTTP/".starts_with(buf) {
            ResponseParse::Incomplete
        } else {
            ResponseParse::Invalid
        };
    }
    if !buf.starts_with(b"HTTP/") {
        return ResponseParse::Invalid;
    }
    let Some(header_end) = memchr::memmem::find(buf, b"\r\n\r\n").map(|idx| idx + 4) else {
        return if buf.len() > MAX_RESPONSE_HEADERS {
            ResponseParse::Invalid
        } else {
            ResponseParse::Incomplete
        };
    };
    if header_end > MAX_RESPONSE_HEADERS {
        return ResponseParse::Invalid;
    }
    let head = match std::str::from_utf8(&buf[..header_end - 4]) {
        Ok(head) => head,
        Err(_) => return ResponseParse::Invalid,
    };
    let mut lines = head.split("\r\n");
    let Some(status_line) = lines.next() else {
        return ResponseParse::Invalid;
    };
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return ResponseParse::Invalid;
    }
    let Ok(status) = status_parts.next().unwrap_or("").parse::<u16>() else {
        return ResponseParse::Invalid;
    };
    let reason = status_parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    let mut content_length = None::<usize>;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return ResponseParse::Invalid;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name.eq_ignore_ascii_case("content-length") && content_length.is_none() {
            content_length = value.parse::<usize>().ok();
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
        headers.push((name, value));
    }

    let no_body = (100..200).contains(&status)
        || status == 204
        || status == 304
        || method.eq_ignore_ascii_case("head");
    if no_body {
        return ResponseParse::Complete {
            response: CompleteResponse {
                status,
                reason,
                headers,
                body: Vec::new(),
                rewritable: true,
            },
            consumed: header_end,
        };
    }

    let body_bytes = &buf[header_end..];
    if chunked {
        return match parse_chunked_body(body_bytes) {
            ChunkedParse::Complete { body, consumed } => ResponseParse::Complete {
                response: {
                    let rewritable = try_decoded_body(&headers, &body).is_some();
                    CompleteResponse {
                        status,
                        reason,
                        body: decoded_body(&headers, &body),
                        headers,
                        rewritable,
                    }
                },
                consumed: header_end + consumed,
            },
            ChunkedParse::Incomplete => ResponseParse::Incomplete,
            ChunkedParse::Invalid => ResponseParse::Invalid,
        };
    }
    let Some(length) = content_length else {
        return ResponseParse::Invalid;
    };
    if length > MAX_BUFFERED_RESPONSE {
        return ResponseParse::Invalid;
    }
    if body_bytes.len() < length {
        return ResponseParse::Incomplete;
    }
    let raw_body = &body_bytes[..length];
    let rewritable = try_decoded_body(&headers, raw_body).is_some();
    ResponseParse::Complete {
        response: CompleteResponse {
            status,
            reason,
            body: decoded_body(&headers, raw_body),
            headers,
            rewritable,
        },
        consumed: header_end + length,
    }
}

fn drain_complete_responses(state: &mut ResponseState, method: &str) -> Vec<CompleteResponse> {
    let mut out = Vec::new();
    loop {
        match parse_http_response(&state.bytes, method) {
            ResponseParse::Complete { response, consumed } => {
                state.bytes.drain(..consumed);
                out.push(response);
            }
            ResponseParse::Incomplete => break,
            ResponseParse::Invalid => {
                state.bytes.clear();
                break;
            }
        }
    }
    out
}

fn observe_incoming_chunk(conn: usize, ptr: usize, len: usize) {
    if conn == 0 || ptr == 0 || len == 0 || len > MAX_BUFFERED_RESPONSE {
        return;
    }
    // `fill_buf` can return the same unconsumed rustls chunk repeatedly. Copy
    // it only when it is not a suffix of the chunk already observed; otherwise
    // partial HTTP parses would duplicate plaintext in the response buffer.
    let Some(bytes) = unique_chunk_bytes(conn, ptr, len) else {
        return;
    };
    let mut responses = Vec::new();
    if let Ok(mut states) = RESPONSE_STATES.lock() {
        let cutoff = Instant::now() - Duration::from_secs(10);
        states.retain(|_, state| {
            state.created >= cutoff && state.bytes.len() <= MAX_BUFFERED_RESPONSE
        });
        let exists = states.contains_key(&conn);
        if !exists {
            let prefix_len = bytes.len().min(5);
            if !b"HTTP/"[..prefix_len].eq(&bytes[..prefix_len]) {
                return;
            }
        }
        let state = states.entry(conn).or_insert_with(|| ResponseState {
            bytes: Vec::new(),
            created: Instant::now(),
        });
        if state.bytes.len().saturating_add(bytes.len()) > MAX_BUFFERED_RESPONSE {
            states.remove(&conn);
            return;
        }
        state.bytes.extend_from_slice(&bytes);
        state.created = Instant::now();
        let method = REQUEST_CONTEXTS
            .lock()
            .ok()
            .and_then(|contexts| {
                contexts
                    .get(&conn)
                    .and_then(|queue| queue.front())
                    .map(|ctx| ctx.method.clone())
            })
            .unwrap_or_default();
        responses = drain_complete_responses(state, &method);
        if state.bytes.is_empty() {
            states.remove(&conn);
        }
    }
    for response in responses {
        dispatch_response(conn, response);
    }
}

fn headers_json(headers: &[(String, String)]) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    for (name, value) in headers {
        if let Some(existing) = out.get_mut(name) {
            if let Some(array) = existing.as_array_mut() {
                array.push(serde_json::Value::String(value.clone()));
            } else {
                let prior = existing.take();
                *existing = serde_json::json!([prior, value]);
            }
        } else {
            out.insert(name.clone(), serde_json::Value::String(value.clone()));
        }
    }
    out
}

fn response_payload(context: &PendingRequestContext, response: &CompleteResponse) -> serde_json::Value {
    use base64::Engine;
    let mut payload = serde_json::json!({
        "method": context.method,
        "path": context.path,
        "target": context.target,
        "query": context.query,
        "status": response.status,
        "statusText": response.reason,
        "headers": headers_json(&response.headers),
        "body": String::from_utf8_lossy(&response.body),
    });
    if std::str::from_utf8(&response.body).is_err()
        && let Some(object) = payload.as_object_mut()
    {
        object.insert(
            "bodyBase64".to_string(),
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&response.body)),
        );
    }
    payload
}

fn dispatch_response(conn: usize, response: CompleteResponse) {
    // Interim 1xx responses do not complete the request/response pair. In
    // particular, consuming the FIFO context for 100 Continue would misalign
    // the final response that follows it.
    if (100..200).contains(&response.status) && response.status != 101 {
        return;
    }
    let Some(handle) = crate::gateway::runtime_handle() else {
        return;
    };
    // Uncorrelated responses are never exposed. Besides avoiding attribution
    // mistakes, this keeps authentication responses out of plugins because
    // `/auth/*` and `/oauth2/*` requests are intentionally not recorded.
    let Some(context) = pop_request_context(conn) else {
        return;
    };
    let method = context.method.to_ascii_lowercase();
    let topic = format!("discord-response:{}:{}", method, context.path);
    if !handle.has_subscription(&topic) {
        return;
    }
    handle.dispatch_async(topic, response_payload(&context, &response));
}

unsafe fn plaintext_queue_entries(
    received_plaintext: usize,
    expected_ptr: usize,
    expected_len: usize,
) -> Option<Vec<QueueEntryInfo>> {
    if received_plaintext == 0 || expected_ptr == 0 || expected_len == 0 {
        return None;
    }
    // rustls 0.23 `ChunkVecBuffer` starts with `prefix_used`, followed by an
    // inline `VecDeque<Vec<u8>>`. The compiler layout is not contractual, so
    // every field is validated against the live first plaintext chunk before
    // any write is considered.
    let read_usize = |addr: usize| unsafe { std::ptr::read_volatile(addr as *const usize) };
    // Offsets confirmed in the Phoenix binary's `ChunkVecBuffer::chunk` and
    // `consume` code: inline VecDeque at +0x10, queue len at +0x28, prefix at
    // +0x30. VecDeque words are cap, ptr, head, len.
    let prefix_used = read_usize(received_plaintext + 0x30);
    if prefix_used != 0 {
        return None;
    }
    let queue_cap = read_usize(received_plaintext + 0x10);
    let queue_ptr = read_usize(received_plaintext + 0x18);
    let queue_head = read_usize(received_plaintext + 0x20);
    let queue_len = read_usize(received_plaintext + 0x28);
    if queue_ptr == 0
        || queue_len == 0
        || queue_cap == 0
        || !queue_cap.is_power_of_two()
        || queue_cap > 1024
        || queue_len > queue_cap
        || queue_head >= queue_cap
    {
        return None;
    }
    let mut entries = Vec::with_capacity(queue_len);
    let mut total = 0usize;
    for index in 0..queue_len {
        let slot = (queue_head + index) & (queue_cap - 1);
        let entry_addr = queue_ptr.checked_add(slot.checked_mul(24)?)?;
        let cap = read_usize(entry_addr);
        let ptr = read_usize(entry_addr + 8);
        let len = read_usize(entry_addr + 16);
        if ptr == 0 || len > cap || cap > MAX_REWRITE_STREAM {
            return None;
        }
        total = total.checked_add(len)?;
        if total > MAX_REWRITE_STREAM {
            return None;
        }
        entries.push(QueueEntryInfo {
            entry_addr,
            cap,
            ptr,
            len,
        });
    }
    let first = entries.first()?;
    let first_end = first.ptr.checked_add(first.len)?;
    let expected_end = expected_ptr.checked_add(expected_len)?;
    if expected_ptr < first.ptr || expected_end > first_end {
        return None;
    }
    Some(entries)
}

unsafe fn read_plaintext_stream(
    received_plaintext: usize,
    expected_ptr: usize,
    expected_len: usize,
) -> Option<Vec<u8>> {
    let entries = unsafe { plaintext_queue_entries(received_plaintext, expected_ptr, expected_len)? };
    let total = entries.iter().try_fold(0usize, |sum, entry| sum.checked_add(entry.len))?;
    if total > MAX_REWRITE_STREAM {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for entry in entries {
        if entry.len == 0 {
            continue;
        }
        // SAFETY: `plaintext_queue_entries` validated these lengths against
        // the owning rustls Vec allocations.
        let bytes = unsafe { std::slice::from_raw_parts(entry.ptr as *const u8, entry.len) };
        out.extend_from_slice(bytes);
    }
    Some(out)
}

unsafe fn rewrite_plaintext_stream(
    received_plaintext: usize,
    expected_ptr: usize,
    expected_len: usize,
    new_stream: Vec<u8>,
) -> bool {
    if new_stream.len() > MAX_REWRITE_STREAM || new_stream.is_empty() {
        return false;
    }
    let Some(entries) = (unsafe {
        plaintext_queue_entries(received_plaintext, expected_ptr, expected_len)
    }) else {
        return false;
    };
    if let Some(first) = entries.first() {
        // SAFETY: re-read only the already validated first metadata words.
        let (cap, ptr, len) = unsafe {
            (
                std::ptr::read_volatile(first.entry_addr as *const usize),
                std::ptr::read_volatile((first.entry_addr + 8) as *const usize),
                std::ptr::read_volatile((first.entry_addr + 16) as *const usize),
            )
        };
        if cap != first.cap || ptr != first.ptr || len != first.len {
            return false;
        }
    } else {
        return false;
    }
    let mut replacement = Vec::with_capacity(new_stream.len());
    replacement.extend_from_slice(&new_stream);
    let new_cap = replacement.capacity();
    let new_ptr = replacement.as_mut_ptr() as usize;
    let new_len = replacement.len();
    std::mem::forget(replacement);

    for (index, entry) in entries.iter().enumerate() {
        // SAFETY: the queue entries are owned by rustls. `u8` has no drop
        // glue, so emptying trailing chunks by len is representationally safe;
        // their allocations remain owned and are freed when the queue drops.
        unsafe {
            if index == 0 {
                let cap = std::ptr::read_volatile(entry.entry_addr as *const usize);
                let ptr = std::ptr::read_volatile((entry.entry_addr + 8) as *const usize);
                let len = std::ptr::read_volatile((entry.entry_addr + 16) as *const usize);
                if cap != entry.cap || ptr != entry.ptr || len != entry.len {
                    return false;
                }
                std::ptr::write_volatile(entry.entry_addr as *mut usize, new_cap);
                std::ptr::write_volatile((entry.entry_addr + 8) as *mut usize, new_ptr);
                std::ptr::write_volatile((entry.entry_addr + 16) as *mut usize, new_len);
                drop(Vec::from_raw_parts(entry.ptr as *mut u8, entry.len, entry.cap));
            } else if entry.len != 0 {
                std::ptr::write_volatile((entry.entry_addr + 16) as *mut usize, 0);
            }
        }
    }
    true
}

unsafe fn take_plaintext_stream(
    received_plaintext: usize,
    expected_ptr: usize,
    expected_len: usize,
) -> Option<Vec<u8>> {
    let entries = unsafe { plaintext_queue_entries(received_plaintext, expected_ptr, expected_len)? };
    let total = entries.iter().try_fold(0usize, |sum, entry| sum.checked_add(entry.len))?;
    if total == 0 || total > MAX_REWRITE_STREAM {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for entry in &entries {
        if entry.len == 0 {
            continue;
        }
        // SAFETY: metadata was validated against the owning rustls queue.
        let bytes = unsafe { std::slice::from_raw_parts(entry.ptr as *const u8, entry.len) };
        out.extend_from_slice(bytes);
    }

    let read_usize = |addr: usize| unsafe { std::ptr::read_volatile(addr as *const usize) };
    let queue_ptr = read_usize(received_plaintext + 0x18);
    let queue_len = read_usize(received_plaintext + 0x28);
    if queue_ptr == 0 || queue_len != entries.len() {
        return None;
    }
    for entry in &entries {
        let cap = read_usize(entry.entry_addr);
        let ptr = read_usize(entry.entry_addr + 8);
        let len = read_usize(entry.entry_addr + 16);
        if cap != entry.cap || ptr != entry.ptr || len != entry.len {
            return None;
        }
    }
    for entry in &entries {
        unsafe {
            if entry.ptr != 0 && entry.cap >= entry.len {
                drop(Vec::from_raw_parts(entry.ptr as *mut u8, entry.len, entry.cap));
            }
            std::ptr::write_volatile(entry.entry_addr as *mut usize, 0);
            std::ptr::write_volatile((entry.entry_addr + 8) as *mut usize, 1);
            std::ptr::write_volatile((entry.entry_addr + 16) as *mut usize, 0);
        }
    }
    unsafe {
        std::ptr::write_volatile((received_plaintext + 0x20) as *mut usize, 0);
        std::ptr::write_volatile((received_plaintext + 0x28) as *mut usize, 0);
    }
    rest_debug_log(format!(
        "withheld plaintext rp={received_plaintext:#x} len={total} chunks={}",
        entries.len()
    ));
    Some(out)
}

pub(crate) unsafe fn append_plaintext(conn: usize, bytes: &[u8]) -> bool {
    if conn == 0 || bytes.is_empty() || bytes.len() > MAX_REWRITE_STREAM {
        rest_debug_log(format!("synthetic append rejected input conn={conn:#x} len={}", bytes.len()));
        return false;
    }
    let Some(received_plaintext) = conn.checked_add(RECEIVED_PLAINTEXT_OFFSET) else {
        return false;
    };
    // Layout confirmed against the Phoenix binary: inline VecDeque at +0x10
    // (cap/ptr/head/len), queue len at +0x28 and prefix_used at +0x30.
    let read_usize = |addr: usize| unsafe { std::ptr::read_volatile(addr as *const usize) };
    let prefix = read_usize(received_plaintext + 0x30);
    let mut queue_cap = read_usize(received_plaintext + 0x10);
    let mut queue_ptr = read_usize(received_plaintext + 0x18);
    let queue_head = read_usize(received_plaintext + 0x20);
    let queue_len = read_usize(received_plaintext + 0x28);
    // Synthetic responses are only safe at a request boundary. If plaintext is
    // already queued, appending could reorder bytes inside another response.
    if prefix != 0 || queue_len != 0 {
        rest_debug_log(format!(
            "synthetic append busy conn={conn:#x} rp={received_plaintext:#x} prefix={prefix} qlen={queue_len}"
        ));
        return false;
    }
    if queue_cap == 0 {
        if queue_head != 0 {
            return false;
        }
        // VecDeque<Vec<u8>> entries are three words. A backing Vec of raw
        // three-word entries has the same allocation size and alignment, and
        // is intentionally leaked into the queue.
        type RawEntry = [usize; 3];
        let mut backing: Vec<RawEntry> = Vec::with_capacity(4);
        queue_ptr = backing.as_mut_ptr() as usize;
        queue_cap = backing.capacity();
        std::mem::forget(backing);
        unsafe {
            std::ptr::write_volatile((received_plaintext + 0x10) as *mut usize, queue_cap);
            std::ptr::write_volatile((received_plaintext + 0x18) as *mut usize, queue_ptr);
        }
    }
    if queue_ptr == 0
        || queue_cap == 0
        || !queue_cap.is_power_of_two()
        || queue_cap > 1024
        || queue_head >= queue_cap
    {
        rest_debug_log(format!(
            "synthetic append bad queue conn={conn:#x} qcap={queue_cap:#x} qptr={queue_ptr:#x} qhead={queue_head}"
        ));
        return false;
    }
    let slot = queue_head & (queue_cap - 1);
    let Some(entry_addr) = queue_ptr.checked_add(slot.checked_mul(24).unwrap_or(usize::MAX)) else {
        return false;
    };
    let mut chunk = Vec::with_capacity(bytes.len());
    chunk.extend_from_slice(bytes);
    let chunk_cap = chunk.capacity();
    let chunk_ptr = chunk.as_mut_ptr() as usize;
    let chunk_len = chunk.len();
    std::mem::forget(chunk);
    unsafe {
        std::ptr::write_volatile(entry_addr as *mut usize, chunk_cap);
        std::ptr::write_volatile((entry_addr + 8) as *mut usize, chunk_ptr);
        std::ptr::write_volatile((entry_addr + 16) as *mut usize, chunk_len);
        std::ptr::write_volatile((received_plaintext + 0x28) as *mut usize, 1);
    }
    rest_debug_log(format!(
        "synthetic append ok conn={conn:#x} rp={received_plaintext:#x} len={chunk_len} qcap={queue_cap}"
    ));
    true
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= 8192 && !value.contains('\r') && !value.contains('\n')
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
}

fn push_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.push((name.to_ascii_lowercase(), value.to_string()));
}

fn modified_binary_body(modification: &serde_json::Value) -> Option<Option<Vec<u8>>> {
    use base64::Engine;
    let text = modification.get("bodyBase64").and_then(|value| value.as_str())?;
    if text.len() > MAX_REWRITE_STREAM * 2 {
        return Some(None);
    }
    Some(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()
            .filter(|body| body.len() <= MAX_BUFFERED_RESPONSE),
    )
}

fn build_modified_response(
    context: &PendingRequestContext,
    response: &CompleteResponse,
    modification: &serde_json::Value,
) -> Option<Vec<u8>> {
    if !response.rewritable {
        return None;
    }
    let status = modification
        .get("status")
        .and_then(|value| value.as_u64())
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| (100..=999).contains(value))
        .unwrap_or(response.status);
    let reason = modification
        .get("statusText")
        .and_then(|value| value.as_str())
        .filter(|value| valid_header_value(value) && value.len() <= 128)
        .unwrap_or(&response.reason)
        .to_string();
    let mut headers = response.headers.clone();
    remove_header(&mut headers, "content-encoding");
    remove_header(&mut headers, "content-length");
    remove_header(&mut headers, "transfer-encoding");

    if let Some(edits) = modification.get("headers").and_then(|value| value.as_object()) {
        for (name, value) in edits.iter().take(64) {
            if !valid_header_name(name) {
                continue;
            }
            let name = name.to_ascii_lowercase();
            if matches!(name.as_str(), "content-length" | "content-encoding" | "transfer-encoding") {
                continue;
            }
            remove_header(&mut headers, &name);
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::String(text) if valid_header_value(text) => {
                    push_header(&mut headers, &name, text);
                }
                serde_json::Value::Array(items) => {
                    for text in items.iter().take(8).filter_map(|item| item.as_str()) {
                        if valid_header_value(text) {
                            push_header(&mut headers, &name, text);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let no_body = (100..200).contains(&status)
        || status == 204
        || status == 304
        || context.method.eq_ignore_ascii_case("head");
    let body = if no_body {
        Vec::new()
    } else if let Some(binary) = modified_binary_body(modification) {
        binary?
    } else if let Some(text) = modification.get("body").and_then(|value| value.as_str()) {
        text.as_bytes().to_vec()
    } else {
        response.body.clone()
    };
    if body.len() > MAX_BUFFERED_RESPONSE {
        return None;
    }
    if !no_body {
        remove_header(&mut headers, "content-length");
        push_header(&mut headers, "content-length", &body.len().to_string());
    }

    let mut out = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
    for (name, value) in headers {
        if !valid_header_name(&name) || !valid_header_value(&value) {
            return None;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
        if out.len() > MAX_RESPONSE_HEADERS {
            return None;
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    if out.len() > MAX_REWRITE_STREAM {
        return None;
    }
    Some(out)
}

fn default_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

pub(crate) fn build_synthetic_response(
    method: &str,
    definition: &serde_json::Value,
) -> Option<Vec<u8>> {
    let object = definition.as_object()?;
    let status = object
        .get("status")
        .and_then(|value| value.as_u64())
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| (100..=999).contains(value))
        .unwrap_or(200);
    let reason = object
        .get("statusText")
        .and_then(|value| value.as_str())
        .filter(|value| valid_header_value(value) && value.len() <= 128)
        .unwrap_or_else(|| default_reason(status))
        .to_string();
    let mut headers = Vec::new();
    if let Some(edits) = object.get("headers").and_then(|value| value.as_object()) {
        for (name, value) in edits.iter().take(64) {
            if !valid_header_name(name) {
                continue;
            }
            let name = name.to_ascii_lowercase();
            if matches!(name.as_str(), "content-length" | "content-encoding" | "transfer-encoding") {
                continue;
            }
            match value {
                serde_json::Value::String(text) if valid_header_value(text) => {
                    push_header(&mut headers, &name, text);
                }
                serde_json::Value::Array(items) => {
                    for text in items.iter().take(8).filter_map(|item| item.as_str()) {
                        if valid_header_value(text) {
                            push_header(&mut headers, &name, text);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let no_body = (100..200).contains(&status)
        || status == 204
        || status == 304
        || method.eq_ignore_ascii_case("head");
    let body = if no_body {
        Vec::new()
    } else if let Some(binary) = modified_binary_body(definition) {
        binary?
    } else {
        match object.get("body") {
            Some(serde_json::Value::String(text)) => text.as_bytes().to_vec(),
            Some(value) if !value.is_null() => value.to_string().into_bytes(),
            _ => Vec::new(),
        }
    };
    if body.len() > MAX_BUFFERED_RESPONSE {
        return None;
    }
    if !body.is_empty() && !headers.iter().any(|(name, _)| name == "content-type") {
        push_header(&mut headers, "content-type", "application/json");
    }
    if !no_body {
        push_header(&mut headers, "content-length", &body.len().to_string());
    }

    let mut out = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
        if out.len() > MAX_RESPONSE_HEADERS {
            return None;
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    if out.len() > MAX_REWRITE_STREAM {
        return None;
    }
    Some(out)
}

enum InterceptOutcome {
    Pass,
    Rewritten,
    Withheld,
}

fn try_intercept_response(
    conn: usize,
    received_plaintext: usize,
    ptr: usize,
    len: usize,
) -> InterceptOutcome {
    if conn == 0 || received_plaintext == 0 || ptr == 0 || len == 0 {
        return InterceptOutcome::Pass;
    }
    let prior = withheld_states()
        .get(&conn)
        .map(|state| (state.bytes.clone(), state.context.clone()));
    let context = prior
        .as_ref()
        .map(|(_, context)| context.clone())
        .or_else(|| peek_request_context(conn));
    let Some(context) = context else {
        return if prior.is_some() {
            InterceptOutcome::Withheld
        } else {
            InterceptOutcome::Pass
        };
    };
    let method = context.method.to_ascii_lowercase();
    let topic = format!("discord-response-edit:{}:{}", method, context.path);
    let handle = crate::gateway::runtime_handle();
    let intercepting = handle
        .as_ref()
        .is_some_and(|handle| handle.has_subscription(&topic));
    if prior.is_none() && !intercepting {
        return InterceptOutcome::Pass;
    }

    let Some(current) = (unsafe { read_plaintext_stream(received_plaintext, ptr, len) }) else {
        return if prior.is_some() {
            InterceptOutcome::Withheld
        } else {
            InterceptOutcome::Pass
        };
    };
    let mut stream = prior
        .as_ref()
        .map(|(bytes, _)| bytes.clone())
        .unwrap_or_default();
    stream.extend_from_slice(&current);
    if stream.len() > MAX_REWRITE_STREAM {
        if prior.is_some() {
            if unsafe { rewrite_plaintext_stream(received_plaintext, ptr, len, stream) } {
                withheld_states().remove(&conn);
                return InterceptOutcome::Rewritten;
            }
            return InterceptOutcome::Withheld;
        }
        return InterceptOutcome::Pass;
    }

    match parse_http_response(&stream, &context.method) {
        ResponseParse::Incomplete => {
            if !intercepting || stream.len() > MAX_BUFFERED_RESPONSE {
                if prior.is_some()
                    && unsafe { rewrite_plaintext_stream(received_plaintext, ptr, len, stream) }
                {
                    withheld_states().remove(&conn);
                    return InterceptOutcome::Rewritten;
                }
                return if prior.is_some() {
                    InterceptOutcome::Withheld
                } else {
                    InterceptOutcome::Pass
                };
            }
            let Some(taken) = (unsafe { take_plaintext_stream(received_plaintext, ptr, len) }) else {
                return if prior.is_some() {
                    InterceptOutcome::Withheld
                } else {
                    InterceptOutcome::Pass
                };
            };
            let mut bytes = prior.map(|(bytes, _)| bytes).unwrap_or_default();
            bytes.extend_from_slice(&taken);
            withheld_states().insert(conn, WithheldResponse { bytes, context });
            InterceptOutcome::Withheld
        }
        ResponseParse::Invalid => {
            if prior.is_none() {
                return InterceptOutcome::Pass;
            }
            if unsafe { rewrite_plaintext_stream(received_plaintext, ptr, len, stream) } {
                withheld_states().remove(&conn);
                InterceptOutcome::Rewritten
            } else {
                InterceptOutcome::Withheld
            }
        }
        ResponseParse::Complete { response, consumed } => {
            let mut rewritten = if intercepting && response.rewritable {
                let Some(handle) = handle.as_ref() else {
                    return if prior.is_some() {
                        InterceptOutcome::Withheld
                    } else {
                        InterceptOutcome::Pass
                    };
                };
                let payload = response_payload(&context, &response);
                match handle.dispatch_with_timeout(topic, payload, Duration::from_secs(2)) {
                    Ok(HookAction::Drop) => {
                        let suffix = stream[consumed..].to_vec();
                        if suffix.is_empty() {
                            if unsafe { take_plaintext_stream(received_plaintext, ptr, len) }.is_some() {
                                withheld_states().remove(&conn);
                                handle.push_log(format!(
                                    "[gateway] dropped macOS REST response {} status {}",
                                    context.method, response.status
                                ));
                                return InterceptOutcome::Withheld;
                            }
                            return if prior.is_some() {
                                InterceptOutcome::Withheld
                            } else {
                                InterceptOutcome::Pass
                            };
                        }
                        if unsafe { rewrite_plaintext_stream(received_plaintext, ptr, len, suffix) } {
                            withheld_states().remove(&conn);
                            handle.push_log(format!(
                                "[gateway] dropped macOS REST response {} status {}",
                                context.method, response.status
                            ));
                            return InterceptOutcome::Rewritten;
                        }
                        return if prior.is_some() {
                            InterceptOutcome::Withheld
                        } else {
                            InterceptOutcome::Pass
                        };
                    }
                    Ok(HookAction::Modify { payload: modification }) => {
                        build_modified_response(&context, &response, &modification)
                            .unwrap_or_else(|| stream.clone())
                    }
                    _ => stream.clone(),
                }
            } else {
                stream.clone()
            };
            if consumed < stream.len() && rewritten == stream {
                // The original stream already contains the pipelined suffix.
            } else if consumed < stream.len() {
                rewritten.extend_from_slice(&stream[consumed..]);
            }
            if rewritten.len() > MAX_REWRITE_STREAM {
                return if prior.is_some() {
                    InterceptOutcome::Withheld
                } else {
                    InterceptOutcome::Pass
                };
            }
            if prior.is_none() && rewritten == stream {
                return InterceptOutcome::Pass;
            }
            if unsafe { rewrite_plaintext_stream(received_plaintext, ptr, len, rewritten.clone()) } {
                withheld_states().remove(&conn);
                if let Some(handle) = handle.as_ref()
                    && rewritten != stream
                {
                    handle.push_log(format!(
                        "[gateway] rewrote macOS REST response {} status {} ({} bytes)",
                        context.method,
                        response.status,
                        rewritten.len()
                    ));
                }
                InterceptOutcome::Rewritten
            } else if prior.is_some() {
                InterceptOutcome::Withheld
            } else {
                InterceptOutcome::Pass
            }
        }
    }
}

fn read_insn(image: &ProcImage, addr: usize) -> Option<u32> {
    if addr == 0 || addr % 4 != 0 || !image.is_text(addr) || !image.is_text(addr + 3) {
        return None;
    }
    // SAFETY: both ends of the four-byte instruction are inside executable
    // text memory, so the complete aligned word is readable.
    Some(unsafe { std::ptr::read_volatile(addr as *const u32) })
}

fn looks_like_into_first_chunk_start(image: &ProcImage, candidate: usize) -> bool {
    const STP_X20_X19: u32 = 0xa9be_4ff4;
    const STP_X29_X30: u32 = 0xa901_7bfd;
    const ADD_X29_SP: u32 = 0x9100_43fd;
    const MOV_X20_X0: u32 = 0xaa00_03f4;
    const MOV_X19_X8: u32 = 0xaa08_03f3;
    const LDR_X0_X0: u32 = 0xf940_0000;
    read_insn(image, candidate) == Some(STP_X20_X19)
        && read_insn(image, candidate + 4) == Some(STP_X29_X30)
        && read_insn(image, candidate + 8) == Some(ADD_X29_SP)
        && read_insn(image, candidate + 12) == Some(MOV_X20_X0)
        && read_insn(image, candidate + 16) == Some(MOV_X19_X8)
        && read_insn(image, candidate + 20) == Some(LDR_X0_X0)
        && read_insn(image, candidate + 24).is_some_and(|insn| insn & 0xfc00_0000 == 0x9400_0000)
}

fn locate_into_first_chunk(image: &ProcImage) -> Option<usize> {
    let strings = image.find_bytes(UNEXPECTED_EOF_MESSAGE);
    if strings.len() != 1 {
        return None;
    }
    let target = strings[0] as u64;
    let targets = [target].into_iter().collect();
    let mut refs = Vec::new();
    for &(lo, hi) in image.text_ranges() {
        if hi <= lo {
            continue;
        }
        // SAFETY: text ranges describe executable memory in this process. They
        // are read-only here and remain mapped for the process lifetime.
        let bytes = unsafe { std::slice::from_raw_parts(lo as *const u8, hi - lo) };
        refs.extend(arm64_refs_to_targets(lo as u64, bytes, &targets));
    }
    refs.sort_by_key(|reference| reference.start);
    for reference in refs {
        for distance in (4..=0x100).step_by(4) {
            let Some(candidate) = reference
                .start
                .checked_sub(distance)
                .and_then(|addr| usize::try_from(addr).ok())
            else {
                continue;
            };
            if !image.is_text(candidate) {
                continue;
            }
            if looks_like_into_first_chunk_start(image, candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

type ReaderFirstChunk =
    unsafe extern "Rust" fn(reader: usize) -> Result<&'static [u8], std::io::Error>;

unsafe extern "Rust" fn incoming_detour(reader: usize) -> Result<&'static [u8], std::io::Error> {
    let Some(original) = INCOMING_ORIGINAL.get().copied() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "incoming hook not initialized",
        ));
    };
    let original: ReaderFirstChunk = unsafe { std::mem::transmute(original) };
    let received_plaintext = if reader != 0 {
        // SAFETY: the rustls Reader layout stores the ChunkVecBuffer reference
        // in its first word for the duration of this call.
        unsafe { std::ptr::read_volatile(reader as *const usize) }
    } else {
        0
    };
    let conn = received_plaintext
        .checked_sub(RECEIVED_PLAINTEXT_OFFSET)
        .unwrap_or(0);
    let result = unsafe { original(reader) };
    if let Ok(bytes) = result {
        let ptr = bytes.as_ptr() as usize;
        let len = bytes.len();
        let has_context = peek_request_context(conn).is_some();
        let preview = unsafe { std::slice::from_raw_parts(ptr as *const u8, len.min(12)) }
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("");
        rest_debug_log(format!(
            "incoming chunk conn={conn:#x} rp={received_plaintext:#x} len={len} ctx={has_context} hex={preview}"
        ));
        match catch_unwind(AssertUnwindSafe(|| {
            try_intercept_response(conn, received_plaintext, ptr, len)
        }))
        .unwrap_or(InterceptOutcome::Pass)
        {
            InterceptOutcome::Rewritten => {
                let rewritten = unsafe { original(reader) };
                if let Ok(bytes) = rewritten {
                    let ptr = bytes.as_ptr() as usize;
                    let len = bytes.len();
                    let _ = catch_unwind(AssertUnwindSafe(|| observe_incoming_chunk(conn, ptr, len)));
                }
                return rewritten;
            }
            InterceptOutcome::Withheld => {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            InterceptOutcome::Pass => {}
        }
        let _ = catch_unwind(AssertUnwindSafe(|| observe_incoming_chunk(conn, ptr, len)));
        return Ok(bytes);
    }
    result
}

pub(crate) unsafe fn install(image: &ProcImage) -> Option<String> {
    let target = locate_into_first_chunk(image)?;
    let trampoline = unsafe { branch_trampoline(target) }?;
    let _ = INCOMING_ORIGINAL.set(trampoline);
    if !unsafe { patch_branch_hook(target, incoming_detour as *const () as usize) } {
        return None;
    }
    Some(format!(
        "[gateway] hooked macOS plaintext REST responses at {target:#x}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_one(buf: &[u8]) -> CompleteResponse {
        match parse_http_response(buf, "get") {
            ResponseParse::Complete { response, consumed } => {
                assert_eq!(consumed, buf.len());
                response
            }
            other => panic!(
                "unexpected parse result: {}",
                match other {
                    ResponseParse::Incomplete => "incomplete",
                    ResponseParse::Invalid => "invalid",
                    ResponseParse::Complete { .. } => "complete",
                }
            ),
        }
    }

    #[test]
    fn parses_content_length_response() {
        let response = parse_one(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}");
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "OK");
        assert_eq!(response.body, b"{\"a\":1}");
        assert!(response
            .headers
            .iter()
            .any(|(name, value)| name == "content-type" && value == "application/json"));
    }

    #[test]
    fn parses_chunked_response() {
        let response = parse_one(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n3;ext=x\r\nxyz\r\n0\r\n\r\n");
        assert_eq!(response.body, b"abcdxyz");
    }

    #[test]
    fn reports_incomplete_content_length() {
        assert!(matches!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", "get"),
            ResponseParse::Incomplete
        ));
    }

    #[test]
    fn skips_no_body_statuses() {
        let response = parse_one(b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n");
        assert!(response.body.is_empty());
    }

    #[test]
    fn parses_two_pipelined_responses() {
        let mut state = ResponseState {
            bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            created: Instant::now(),
        };
        let responses = drain_complete_responses(&mut state, "get");
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].body, b"a");
        assert_eq!(responses[1].status, 404);
        assert!(state.bytes.is_empty());
    }

    #[test]
    fn decodes_gzip_response_body() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"{\"ok\":true}").unwrap();
        let compressed = encoder.finish().unwrap();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        wire.extend_from_slice(&compressed);
        let response = parse_one(&wire);
        assert_eq!(response.body, b"{\"ok\":true}");
    }

    #[test]
    fn decodes_brotli_response_body() {
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            use std::io::Write;
            writer.write_all(b"{\"ok\":true}").unwrap();
        }
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        wire.extend_from_slice(&compressed);
        let response = parse_one(&wire);
        assert_eq!(response.body, b"{\"ok\":true}");
    }

    #[test]
    fn decodes_zstd_response_body() {
        let compressed = zstd::stream::encode_all(&b"{\"ok\":true}"[..], 3).unwrap();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        wire.extend_from_slice(&compressed);
        let response = parse_one(&wire);
        assert_eq!(response.body, b"{\"ok\":true}");
    }

    #[test]
    fn repeated_unconsumed_chunks_are_not_duplicated() {
        let conn = 0x5150_0000 + std::process::id() as usize;
        let mut bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec();
        let ptr = bytes.as_ptr() as usize;
        assert!(unique_chunk_bytes(conn, ptr, bytes.len()).is_some());
        assert!(unique_chunk_bytes(conn, ptr, bytes.len()).is_none());
        let consumed = 8usize;
        assert!(unique_chunk_bytes(conn, ptr + consumed, bytes.len() - consumed).is_none());
        bytes[9..12].copy_from_slice(b"404");
        // Allocation reuse at the same address must not hide different plaintext.
        assert!(unique_chunk_bytes(conn, ptr, bytes.len()).is_some());
        let _ = LAST_CHUNKS.lock().ok().map(|mut chunks| chunks.remove(&conn));
    }

    struct TestChunkVecBuffer {
        prefix_used: usize,
        chunks: VecDeque<Vec<u8>>,
        limit: Option<usize>,
    }

    #[test]
    fn plaintext_stream_rewrites_rustls_queue_layout() {
        let first = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold".to_vec();
        let expected_ptr = first.as_ptr() as usize;
        let expected_len = first.len();
        let mut chunks = VecDeque::new();
        chunks.push_back(first);
        chunks.push_back(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec());
        let mut buffer = Box::new(TestChunkVecBuffer {
            prefix_used: 0,
            chunks,
            limit: None,
        });
        let base = (&*buffer) as *const TestChunkVecBuffer as usize;
        assert_eq!(std::ptr::addr_of!(buffer.chunks) as usize - base, 0x10);
        assert_eq!(std::ptr::addr_of!(buffer.prefix_used) as usize - base, 0x30);

        let stream = unsafe { read_plaintext_stream(base, expected_ptr, expected_len) }.unwrap();
        assert!(stream.starts_with(b"HTTP/1.1 200 OK"));
        assert!(stream.ends_with(b"Content-Length: 0\r\n\r\n"));

        let rewritten = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnewHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert!(unsafe {
            rewrite_plaintext_stream(base, expected_ptr, expected_len, rewritten.clone())
        });
        let flattened: Vec<u8> = buffer
            .chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(flattened, rewritten);
        assert_eq!(buffer.prefix_used, 0);
        // Keep the box alive until all raw queue manipulation has finished.
        buffer.limit = None;
    }

    #[test]
    fn withheld_plaintext_can_be_requeued_with_suffix() {
        let first = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd".to_vec();
        let expected_ptr = first.as_ptr() as usize;
        let expected_len = first.len();
        let mut chunks = VecDeque::new();
        chunks.push_back(first);
        let mut buffer = Box::new(TestChunkVecBuffer {
            prefix_used: 0,
            chunks,
            limit: None,
        });
        let base = (&*buffer) as *const TestChunkVecBuffer as usize;
        let taken = unsafe { take_plaintext_stream(base, expected_ptr, expected_len) }.unwrap();
        assert_eq!(taken, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd");
        assert!(buffer.chunks.is_empty());

        buffer
            .chunks
            .push_back(b"\r\n0\r\n\r\n".to_vec());
        let (suffix_ptr, suffix_len) = {
            let suffix = buffer.chunks.front().unwrap();
            (suffix.as_ptr() as usize, suffix.len())
        };
        let mut complete = taken;
        complete.extend_from_slice(b"\r\n0\r\n\r\n");
        assert!(unsafe {
            rewrite_plaintext_stream(base, suffix_ptr, suffix_len, complete.clone())
        });
        let flattened: Vec<u8> = buffer
            .chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(flattened, complete);
        assert_eq!(buffer.prefix_used, 0);
        buffer.limit = None;
    }

    #[test]
    fn append_plaintext_populates_empty_queue() {
        struct TestChunkVecBuffer {
            prefix_used: usize,
            chunks: VecDeque<Vec<u8>>,
            limit: Option<usize>,
        }
        let mut buffer = Box::new(TestChunkVecBuffer {
            prefix_used: 0,
            chunks: VecDeque::new(),
            limit: Some(16 * 1024),
        });
        let base = (&*buffer) as *const TestChunkVecBuffer as usize;
        assert_eq!(std::ptr::addr_of!(buffer.chunks) as usize - base, 0x10);
        assert_eq!(std::ptr::addr_of!(buffer.prefix_used) as usize - base, 0x30);
        let fake_conn = base - RECEIVED_PLAINTEXT_OFFSET;
        assert!(unsafe { append_plaintext(fake_conn, b"HTTP/1.1 204 No Content\r\n\r\n") });
        let flattened: Vec<u8> = buffer
            .chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(flattened, b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(buffer.chunks.len(), 1);
        buffer.limit = None;
    }

    #[test]
    fn binary_response_uses_base64_and_modification_decodes() {
        let response = CompleteResponse {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("content-type".to_string(), "application/octet-stream".to_string())],
            body: vec![0, 159, 146, 150],
            rewritable: true,
        };
        let context = PendingRequestContext {
            method: "GET".to_string(),
            path: "/binary".to_string(),
            target: "/api/v9/binary".to_string(),
            query: String::new(),
            created: Instant::now(),
        };
        let payload = response_payload(&context, &response);
        assert_eq!(payload["bodyBase64"], "AJ+Slg==");
        let rewritten = build_modified_response(
            &context,
            &response,
            &serde_json::json!({"bodyBase64":"AAEC"}),
        )
        .unwrap();
        assert!(rewritten.ends_with(b"\r\n\r\n\x00\x01\x02"));
        assert!(windows_iter(&rewritten).any(|pair| pair == b"content-length: 3"));
    }

    fn windows_iter(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
        bytes.windows(17)
    }

    #[test]
    fn synthetic_response_is_valid_identity_http() {
        let bytes = build_synthetic_response(
            "GET",
            &serde_json::json!({
                "status": 200,
                "headers": {"x-test":"yes"},
                "body": {"ok":true}
            }),
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("x-test: yes\r\n"));
        assert!(text.contains("content-type: application/json\r\n"));
        assert!(text.contains("content-length: 11\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"ok\":true}"));
    }

    #[test]
    fn synthetic_response_accepts_base64_binary_body() {
        let bytes = build_synthetic_response(
            "GET",
            &serde_json::json!({"status": 200, "bodyBase64": "AAEC"}),
        )
        .unwrap();
        assert!(bytes.ends_with(b"\r\n\r\n\x00\x01\x02"));
        assert!(bytes.windows(17).any(|window| window == b"content-length: 3"));
    }

    #[test]
    fn modified_response_is_identity_encoded() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"{\"ok\":true}").unwrap();
        let compressed = encoder.finish().unwrap();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        wire.extend_from_slice(&compressed);
        let response = parse_one(&wire);
        assert!(response.rewritable);
        let context = PendingRequestContext {
            method: "GET".to_string(),
            path: "/channels/1/messages".to_string(),
            target: "/api/v9/channels/1/messages".to_string(),
            query: String::new(),
            created: Instant::now(),
        };
        let rewritten = build_modified_response(
            &context,
            &response,
            &serde_json::json!({
                "status": 209,
                "statusText": "Changed",
                "body": "{\"ok\":false}",
                "headers": {"x-test":"yes","content-type":"application/json"}
            }),
        )
        .unwrap();
        let rewritten_text = String::from_utf8(rewritten).unwrap();
        assert!(rewritten_text.starts_with("HTTP/1.1 209 Changed\r\n"));
        assert!(!rewritten_text.to_ascii_lowercase().contains("content-encoding:"));
        assert!(!rewritten_text.to_ascii_lowercase().contains("transfer-encoding:"));
        assert!(rewritten_text.contains("content-length: 12\r\n"));
        assert!(rewritten_text.contains("x-test: yes\r\n"));
        assert!(rewritten_text.ends_with("\r\n\r\n{\"ok\":false}"));
    }
}
