//! In-process S3-compatible HTTP server fronted by per-device `tokio-netem` TCP proxies.
//!
//! Every sync request from `bucket::Worker` travels through real `ureq` HTTP/1.1 sockets ->
//! `tokio-netem` TCP stream adapters (latency, throttling, MTU slicing, probabilistic
//! termination, wire corruption, and hard RST partitions) -> an S3-compatible server supporting
//! `GET` (`If-None-Match` -> 304), `PUT` (`If-Match` / `If-None-Match: *` -> 412), `DELETE`,
//! plus targeted partial-failure fault injection (e.g. dropping the TCP connection *after*
//! committing a `PUT`, truncating a response mid-body, or returning transient HTTP 500/503/429).

use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
    sync::{oneshot, watch},
};
use tokio_netem::{
    corrupter::Corrupter,
    delayer::{DelayedReader, DelayedWriter, DynamicDuration},
    io::ResetLinger,
    probability::DynamicProbability,
    shutdowner::Shutdowner,
    slicer::{DynamicSize, SlicedWriter},
    terminator::Terminator,
    throttler::{DynamicRate, ThrottledReader, ThrottledWriter},
};

use crate::bucket::SyncCode;

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("tokio runtime for netem tests")
    })
}

/// Server-side fault injected on matching S3 requests (consumed one-shot in FIFO order).
pub enum ServerFault {
    /// Return a specific HTTP status code (e.g. 500, 503, 429) instead of executing the request.
    HttpStatus {
        method: Option<&'static str>,
        key_prefix: String,
        status: u16,
    },
    /// Execute a `PUT` (committing it to the bucket!), then reset the TCP connection before
    /// sending the HTTP 200 response — simulating an ambiguous write / dropped ACK.
    DropAfterCommit { key_prefix: String },
    /// On a matching `GET` (200), send HTTP headers + part of the body, then reset the TCP socket.
    TruncateGetBody { key_prefix: String },
    /// On any matching request, send a `404 Not Found` header + partial XML body, then reset the TCP socket.
    Truncate404Body {
        method: Option<&'static str>,
        key_prefix: String,
    },
    /// On a matching `GET` (200), flip a byte in the sealed ciphertext body before sending.
    CorruptGetBody { key_prefix: String },
    /// Before serving a matching `GET`, run a synchronous hook (e.g., simulating another
    /// device compacting a snapshot while this device is mid-poll).
    BeforeGet {
        key_prefix: String,
        hook: Arc<dyn Fn() + Send + Sync>,
    },
    /// Before serving a matching `PUT`, run a synchronous hook (e.g., simulating an external
    /// bucket wipe right between `PUT log/...` and `PUT head`).
    BeforePut {
        key_prefix: String,
        hook: Arc<dyn Fn() + Send + Sync>,
    },
    /// Serve a matching `GET`/`PUT` 200 response with a whitespace-only `ETag` header.
    EmptyEtag {
        method: Option<&'static str>,
        key_prefix: String,
    },
    /// Serve a matching `GET`/`PUT` 200 response with explicit raw `ETag` header lines
    /// (allowing wildcard `*`, interior `\t`, conflicting duplicates, or identical duplicates).
    RawEtags {
        method: Option<&'static str>,
        key_prefix: String,
        etags: Vec<String>,
    },
    /// Return an HTTP 3xx redirect (e.g. 301/302/303/307/308) with `Location` instead of
    /// executing the request, simulating a captive portal or misconfigured S3 endpoint.
    Redirect {
        method: Option<&'static str>,
        key_prefix: String,
        status: u16,
        location: String,
    },
    /// Return a response with >64 KiB of HTTP headers, triggering `ureq::Error::LargeResponseHeader`.
    OversizedHeaders {
        method: Option<&'static str>,
        key_prefix: String,
    },
    /// Return a one-shot S3 `404 <Code>NoSuchBucket</Code>` response for a matching request.
    NoSuchBucket {
        method: Option<&'static str>,
        key_prefix: String,
    },
}

#[derive(Clone, Debug)]
pub struct StoredObject {
    pub body: Vec<u8>,
    pub etag: String,
}

struct BucketState {
    objects: BTreeMap<String, StoredObject>,
    etag_seq: u64,
    faults: VecDeque<ServerFault>,
    if_match_missing_status: u16,
    put_success_status: u16,
    no_such_bucket: bool,
}

impl Default for BucketState {
    fn default() -> Self {
        Self {
            objects: BTreeMap::new(),
            etag_seq: 0,
            faults: VecDeque::new(),
            if_match_missing_status: 412,
            put_success_status: 200,
            no_such_bucket: false,
        }
    }
}

/// Shared handle to the in-process S3 bucket backing all simulated devices.
#[derive(Clone)]
pub struct S3Bucket {
    state: Arc<Mutex<BucketState>>,
    requests: Arc<AtomicU64>,
    not_modified: Arc<AtomicU64>,
    portal_hits: Arc<AtomicU64>,
    addr: SocketAddr,
    _shutdown: Arc<ShutdownGuard>,
}

struct ShutdownGuard {
    tx: watch::Sender<bool>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(true);
    }
}

#[allow(dead_code)]
impl S3Bucket {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(BucketState::default()));
        let requests = Arc::new(AtomicU64::new(0));
        let not_modified = Arc::new(AtomicU64::new(0));
        let portal_hits = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let state_bg = state.clone();
        let reqs_bg = requests.clone();
        let nm_bg = not_modified.clone();
        let portal_bg = portal_hits.clone();
        let addr = runtime().block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind S3 test listener");
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else {
                                break;
                            };
                            let state = state_bg.clone();
                            let reqs = reqs_bg.clone();
                            let nm = nm_bg.clone();
                            let portal = portal_bg.clone();
                            tokio::spawn(async move {
                                let _ = handle_s3_conn(stream, state, reqs, nm, portal).await;
                            });
                        }
                    }
                }
            });
            addr
        });

        Self {
            state,
            requests,
            not_modified,
            portal_hits,
            addr,
            _shutdown: Arc::new(ShutdownGuard { tx: shutdown_tx }),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn portal_hits(&self) -> u64 {
        self.portal_hits.load(Ordering::Relaxed)
    }

    pub fn inject_fault(&self, fault: ServerFault) {
        self.state.lock().unwrap().faults.push_back(fault);
    }

    pub fn clear_faults(&self) {
        self.state.lock().unwrap().faults.clear();
    }

    pub fn set_if_match_missing_status(&self, status: u16) {
        self.state.lock().unwrap().if_match_missing_status = status;
    }

    pub fn set_put_success_status(&self, status: u16) {
        self.state.lock().unwrap().put_success_status = status;
    }

    pub fn set_no_such_bucket(&self, missing: bool) {
        self.state.lock().unwrap().no_such_bucket = missing;
    }

    pub fn objects(&self) -> BTreeMap<String, StoredObject> {
        self.state.lock().unwrap().objects.clone()
    }

    pub fn put_raw(&self, key: String, body: Vec<u8>) {
        let mut guard = self.state.lock().unwrap();
        guard.etag_seq += 1;
        let etag = format!("\"v{}\"", guard.etag_seq);
        guard.objects.insert(key, StoredObject { body, etag });
    }

    pub fn remove_raw(&self, key: &str) {
        self.state.lock().unwrap().objects.remove(key);
    }

    pub fn clear_objects(&self) {
        self.state.lock().unwrap().objects.clear();
    }

    pub fn request_count(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    pub fn not_modified_count(&self) -> u64 {
        self.not_modified.load(Ordering::Relaxed)
    }

    /// Creates a per-device `tokio-netem` TCP proxy pointing at this S3 bucket.
    pub fn new_netem_link(&self, seed: u64) -> NetemLink {
        NetemLink::start(self.addr, seed)
    }
}

/// A real TCP proxy wrapping every connection in `tokio-netem` stream adapters:
/// `DelayedReader`/`DelayedWriter`, `ThrottledReader`/`ThrottledWriter`, `SlicedWriter`,
/// `Terminator`, `Corrupter`, and `Shutdowner` + TCP RST (`ResetLinger`).
#[derive(Clone)]
pub struct NetemLink {
    addr: SocketAddr,
    pub delay: Arc<DynamicDuration>,
    pub rate_bps: Arc<DynamicRate>,
    pub slice_bytes: Arc<DynamicSize>,
    pub terminate_prob: Arc<DynamicProbability>,
    pub corrupt_prob: Arc<DynamicProbability>,
    partitioned: Arc<AtomicBool>,
    active_killers: Arc<Mutex<Vec<oneshot::Sender<Box<dyn std::error::Error + Send + Sync>>>>>,
    _shutdown: Arc<ShutdownGuard>,
}

#[allow(dead_code)]
impl NetemLink {
    fn start(upstream: SocketAddr, seed: u64) -> Self {
        let delay = DynamicDuration::new(Duration::ZERO);
        let rate_bps = DynamicRate::new(0);
        let slice_bytes = DynamicSize::new(0);
        let terminate_prob = DynamicProbability::new(0.0).unwrap();
        let corrupt_prob = DynamicProbability::new(0.0).unwrap();
        let partitioned = Arc::new(AtomicBool::new(false));
        let active_killers: Arc<
            Mutex<Vec<oneshot::Sender<Box<dyn std::error::Error + Send + Sync>>>>,
        > = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let delay_bg = delay.clone();
        let rate_bg = rate_bps.clone();
        let slice_bg = slice_bytes.clone();
        let term_bg = terminate_prob.clone();
        let corr_bg = corrupt_prob.clone();
        let part_bg = partitioned.clone();
        let killers_bg = active_killers.clone();

        let addr = runtime().block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind netem proxy listener");
            let addr = listener.local_addr().unwrap();
            let conn_counter = Arc::new(AtomicU64::new(seed));

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((mut client, _)) = accepted else {
                                break;
                            };
                            if part_bg.load(Ordering::Acquire) {
                                // Hard network partition: send immediate TCP RST.
                                let _ = client.set_reset_linger();
                                drop(client);
                                continue;
                            }
                            let seq = conn_counter.fetch_add(1, Ordering::Relaxed);
                            let delay = delay_bg.clone();
                            let rate = rate_bg.clone();
                            let slice = slice_bg.clone();
                            let term = term_bg.clone();
                            let corr = corr_bg.clone();
                            let killers = killers_bg.clone();

                            tokio::spawn(async move {
                                let Ok(mut server) = TcpStream::connect(upstream).await else {
                                    let _ = client.set_reset_linger();
                                    return;
                                };
                                let _ = client.set_nodelay(true);
                                let _ = server.set_nodelay(true);

                                let (kill_tx, kill_rx) = oneshot::channel();
                                {
                                    let mut guard = killers.lock().unwrap();
                                    guard.retain(|tx| !tx.is_closed());
                                    guard.push(kill_tx);
                                }

                                let mut term_seed = [0u8; 32];
                                term_seed[..8].copy_from_slice(&seq.to_le_bytes());
                                term_seed[8..16].copy_from_slice(&seed.to_le_bytes());
                                let mut corr_seed = term_seed;
                                corr_seed[31] ^= 0xA5;

                                // Compose real `tokio-netem` adapters around the client TCP stream.
                                let client = tokio::io::BufStream::new(client);
                                let client = Shutdowner::new(client, kill_rx);
                                let client = Terminator::from_seed(client, term, term_seed);
                                let client = Corrupter::from_seed(client, corr, corr_seed);
                                let client = DelayedReader::new(client, delay.clone());
                                let client = DelayedWriter::new(client, delay);
                                let client = ThrottledReader::new(client, rate.clone());
                                let client = ThrottledWriter::new(client, rate);
                                let mut client = SlicedWriter::new(client, slice);

                                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                            });
                        }
                    }
                }
            });
            addr
        });

        Self {
            addr,
            delay,
            rate_bps,
            slice_bytes,
            terminate_prob,
            corrupt_prob,
            partitioned,
            active_killers,
            _shutdown: Arc::new(ShutdownGuard { tx: shutdown_tx }),
        }
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn sync_code(&self, bucket: &str, prefix: &str, key: [u8; 32]) -> SyncCode {
        SyncCode::for_test(self.endpoint(), bucket.into(), prefix.into(), key)
    }

    /// Cuts the network link: rejects new connections with TCP RST and aborts all active streams
    /// via `tokio-netem`'s `Shutdowner`.
    pub fn set_partitioned(&self, offline: bool) {
        self.partitioned.store(offline, Ordering::Release);
        if offline {
            let killers: Vec<_> = self.active_killers.lock().unwrap().drain(..).collect();
            for tx in killers {
                let _ = tx.send(io::Error::new(io::ErrorKind::ConnectionReset, "netem partition").into());
            }
        }
    }

    pub fn is_partitioned(&self) -> bool {
        self.partitioned.load(Ordering::Acquire)
    }

    /// Restores a clean, unimpaired link.
    pub fn heal(&self) {
        self.partitioned.store(false, Ordering::Release);
        self.delay.set(Duration::ZERO);
        self.rate_bps.set(0);
        self.slice_bytes.set(0);
        let _ = self.terminate_prob.set(0.0);
        let _ = self.corrupt_prob.set(0.0);
    }
}

async fn handle_s3_conn(
    stream: TcpStream,
    state: Arc<Mutex<BucketState>>,
    requests: Arc<AtomicU64>,
    not_modified: Arc<AtomicU64>,
    portal_hits: Arc<AtomicU64>,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let Some(target) = parts.next() else {
        return Ok(());
    };

    let mut content_length: usize = 0;
    let mut if_match: Option<String> = None;
    let mut if_none_match: Option<String> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            match name.as_str() {
                "content-length" => {
                    content_length = value.parse().unwrap_or(0);
                }
                "if-match" => if_match = Some(value),
                "if-none-match" => if_none_match = Some(value),
                _ => {}
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await?;
    }

    let mut stream = reader.into_inner();
    requests.fetch_add(1, Ordering::Relaxed);

    // Strip query string and leading `/<bucket>/` to get the object key.
    let path = target.split('?').next().unwrap_or(target);
    if path == "/portal" {
        portal_hits.fetch_add(1, Ordering::Relaxed);
        return write_response(&mut stream, 200, Some("\"portal\""), b"<html>login</html>").await;
    }
    let trimmed = path.trim_start_matches('/');
    let key = match trimmed.split_once('/') {
        Some((_bucket, key)) => percent_decode(key),
        None => percent_decode(trimmed),
    };

    // Check if a matching one-shot server fault is queued.
    let fault = {
        let mut guard = state.lock().unwrap();
        let pos = guard.faults.iter().position(|f| match f {
            ServerFault::HttpStatus {
                method: m,
                key_prefix,
                ..
            }
            | ServerFault::Truncate404Body {
                method: m,
                key_prefix,
            }
            | ServerFault::EmptyEtag {
                method: m,
                key_prefix,
            }
            | ServerFault::RawEtags {
                method: m,
                key_prefix,
                ..
            }
            | ServerFault::Redirect {
                method: m,
                key_prefix,
                ..
            }
            | ServerFault::OversizedHeaders {
                method: m,
                key_prefix,
            }
            | ServerFault::NoSuchBucket {
                method: m,
                key_prefix,
            } => m.is_none_or(|expected| expected == method) && key.starts_with(key_prefix),
            ServerFault::DropAfterCommit { key_prefix }
            | ServerFault::BeforePut { key_prefix, .. } => {
                method == "PUT" && key.starts_with(key_prefix)
            }
            ServerFault::TruncateGetBody { key_prefix }
            | ServerFault::CorruptGetBody { key_prefix }
            | ServerFault::BeforeGet { key_prefix, .. } => {
                method == "GET" && key.starts_with(key_prefix)
            }
        });
        pos.and_then(|idx| guard.faults.remove(idx))
    };

    if let Some(ServerFault::HttpStatus { status, .. }) = fault {
        return write_response(&mut stream, status, None, &[]).await;
    }
    if let Some(ServerFault::Redirect {
        status, location, ..
    }) = fault
    {
        return write_redirect(&mut stream, status, &location).await;
    }
    if let Some(ServerFault::OversizedHeaders { .. }) = fault {
        let mut resp = String::from("HTTP/1.1 200 OK\r\n");
        let pad = "a".repeat(1024);
        for i in 0..72 {
            resp.push_str(&format!("X-Pad-{i}: {pad}\r\n"));
        }
        resp.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        return Ok(());
    }
    if let Some(ServerFault::NoSuchBucket { .. }) = fault {
        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>";
        return write_response(&mut stream, 404, None, body).await;
    }
    if let Some(ServerFault::Truncate404Body { .. }) = fault {
        let full = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>";
        let header = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            full.len()
        );
        let _ = stream.write_all(header.as_bytes()).await;
        // Write only the XML preamble (before `<Code>NoSuchBucket</Code>`), then TCP RST.
        let _ = stream.write_all(&full[..24]).await;
        let _ = stream.flush().await;
        let _ = stream.set_reset_linger();
        return Ok(());
    }
    if let Some(ServerFault::BeforeGet { hook, .. } | ServerFault::BeforePut { hook, .. }) = &fault
    {
        let hook = hook.clone();
        let _ = tokio::task::spawn_blocking(move || hook()).await;
    }

    if state.lock().unwrap().no_such_bucket {
        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>";
        return write_response(&mut stream, 404, None, body).await;
    }

    match method {
        "GET" => {
            let obj = state.lock().unwrap().objects.get(&key).cloned();
            match obj {
                None => write_response(&mut stream, 404, None, &[]).await,
                Some(mut obj) => {
                    if if_none_match.as_deref() == Some("*")
                        || if_none_match.as_deref() == Some(obj.etag.as_str())
                    {
                        not_modified.fetch_add(1, Ordering::Relaxed);
                        return write_response(&mut stream, 304, Some(&obj.etag), &[]).await;
                    }
                    match fault {
                        Some(ServerFault::TruncateGetBody { .. }) => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                obj.etag,
                                obj.body.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let partial = obj.body.len() / 2;
                            let _ = stream.write_all(&obj.body[..partial]).await;
                            let _ = stream.flush().await;
                            let _ = stream.set_reset_linger();
                            Ok(())
                        }
                        Some(ServerFault::CorruptGetBody { .. }) => {
                            if let Some(last) = obj.body.last_mut() {
                                *last ^= 0xFF;
                            }
                            write_response(&mut stream, 200, Some(&obj.etag), &obj.body).await
                        }
                        Some(ServerFault::EmptyEtag { .. }) => {
                            write_response(&mut stream, 200, Some("   "), &obj.body).await
                        }
                        Some(ServerFault::RawEtags { etags, .. }) => {
                            write_response_raw_etags(&mut stream, 200, &etags, &obj.body).await
                        }
                        _ => write_response(&mut stream, 200, Some(&obj.etag), &obj.body).await,
                    }
                }
            }
        }
        "PUT" => {
            let outcome = {
                let mut guard = state.lock().unwrap();
                let existing_etag = guard.objects.get(&key).map(|o| o.etag.clone());
                let fail_status = if if_none_match.as_deref() == Some("*") {
                    existing_etag.is_some().then_some(412)
                } else if let Some(expected) = &if_match {
                    match existing_etag.as_deref() {
                        None => Some(guard.if_match_missing_status),
                        Some(_) if expected == "*" => None,
                        Some(cur) if cur != expected.as_str() => Some(412),
                        Some(_) => None,
                    }
                } else {
                    None
                };
                if let Some(status) = fail_status {
                    Err(status)
                } else {
                    guard.etag_seq += 1;
                    let etag = format!("\"v{}\"", guard.etag_seq);
                    let status = guard.put_success_status;
                    guard.objects.insert(
                        key.clone(),
                        StoredObject {
                            body,
                            etag: etag.clone(),
                        },
                    );
                    Ok((status, etag))
                }
            };
            match outcome {
                Err(status) => write_response(&mut stream, status, None, &[]).await,
                Ok((status, etag)) => {
                    if matches!(fault, Some(ServerFault::DropAfterCommit { .. })) {
                        // Server committed the PUT, now reset TCP before the client sees 200 OK!
                        let _ = stream.set_reset_linger();
                        return Ok(());
                    }
                    match fault {
                        Some(ServerFault::EmptyEtag { .. }) => {
                            write_response(&mut stream, status, Some("   "), &[]).await
                        }
                        Some(ServerFault::RawEtags { etags, .. }) => {
                            write_response_raw_etags(&mut stream, status, &etags, &[]).await
                        }
                        _ => write_response(&mut stream, status, Some(etag.as_str()), &[]).await,
                    }
                }
            }
        }
        "DELETE" => {
            state.lock().unwrap().objects.remove(&key);
            write_response(&mut stream, 204, None, &[]).await
        }
        _ => write_response(&mut stream, 405, None, &[]).await,
    }
}

async fn write_redirect(stream: &mut TcpStream, status: u16, location: &str) -> io::Result<()> {
    let reason = match status {
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        _ => "Redirect",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

async fn write_response_raw_etags(
    stream: &mut TcpStream,
    status: u16,
    etags: &[String],
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for etag in etags {
        head.push_str(&format!("ETag: {etag}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    etag: Option<&str>,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(etag) = etag {
        head.push_str(&format!("ETag: {etag}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
