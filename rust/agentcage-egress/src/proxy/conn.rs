//! One client connection, from the first byte to the last.
//!
//! The decision sequence follows the replaced implementation's layer
//! stack. A transparent connection (or the inside of a `CONNECT` tunnel)
//! is peeked at; a passthrough destination is spliced raw; TLS is
//! terminated with a leaf minted from the `ClientHello`; what is inside is
//! served as HTTP/2 or HTTP/1 by ALPN, else sniffed, and anything that is
//! not HTTP goes to the bypass hook and is closed. The forward listener
//! speaks plaintext HTTP/1 (`CONNECT` and absolute-form); a reverse
//! listener serves HTTP (plain or TLS) to the cage address.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::net::TcpStream;

use super::detect::{self, ClientHello, Plain};
use super::io::{BoxIo, Buffered};
use super::pool::{H2Lease, UpstreamKey, UpstreamPool};
use super::tls::{UpstreamTls, server_config};
use super::upstream::{self, UpstreamConn};
use super::{
    ConnInfo, ConnectPurpose, ConnectTarget, FlowEnd, FlowHandler, ListenerKind, Refusal,
    RequestAction, ResponseStream, ServerAddr, StreamOutcome, TransportSettings, UpstreamError, h1,
    parse_authority,
};
use crate::ca::{CertAuthority, LeafName};
use crate::message::{Headers, Request, Response};

static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

/// What every connection task shares.
pub(crate) struct Shared<H> {
    pub(crate) handler: Arc<H>,
    pub(crate) ca: Arc<CertAuthority>,
    pub(crate) upstream_tls: Arc<UpstreamTls>,
    pub(crate) settings: Arc<ArcSwap<TransportSettings>>,
    pub(crate) budget: Arc<super::budget::BodyBudget>,
    /// Upstream connections kept across client connections.
    pub(crate) pool: Arc<UpstreamPool>,
    /// The cage-facing TLS session ticket key.
    pub(crate) tickets: Option<Arc<dyn rustls::server::ProducesTickets>>,
}

/// The result of running one request through the handler and upstream.
// Built once per request and matched on at once; boxing the upgrade case
// would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Exchanged<F> {
    /// Send this response; the flow (if any) has ended.
    Done(Response),
    /// Send this `101` and relay WebSocket messages; the flow continues.
    Upgrade {
        resp: Response,
        flow: F,
        req: Request,
        upstream: Buffered,
    },
    /// Send this `101`, then treat the connection as a TCP bypass.
    RawUpgrade(Response),
    /// Send this head, then relay the body through `stream` as it
    /// arrives; the flow continues until the body is done.
    Stream {
        resp: Response,
        flow: F,
        stream: Box<dyn ResponseStream>,
        body: UpstreamBody,
    },
}

pub(crate) fn is_websocket(req: &Request, resp: &Response) -> bool {
    resp.status == 101
        && resp
            .headers
            .get("upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && req.headers.get("sec-websocket-version").as_deref() == Some("13")
}

fn is_websocket_request(req: &Request) -> bool {
    req.headers
        .get("upgrade")
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
}

/// Drop an `h2c` upgrade offer: the proxy speaks HTTP/2 only over TLS,
/// and an endpoint switching protocols mid-connection would break it.
fn strip_h2c(req: &mut Request) {
    if req.headers.get("upgrade").as_deref() == Some("h2c") {
        req.headers.remove("upgrade");
        req.headers.remove("connection");
        req.headers.remove("http2-settings");
    }
}

/// The SNI an upstream TLS connection carries, which is also the name its
/// certificate is verified against: always the request's host, the one
/// the handler authorised. The client's own SNI is never used. A client
/// picks it freely, and a request with no `Host` header would otherwise
/// go out under whatever name the client put in its `ClientHello`.
fn upstream_sni(req: &Request) -> Option<String> {
    (req.scheme == "https").then(|| req.host.clone())
}

/// Give an outbound request that has no `Host` header one that names the
/// host it was authorised for, so an upstream never picks a virtual host
/// from anything else (the TLS SNI, a default site). The headers the
/// client sent stay as they are, and a request going to the cage (a
/// reverse listener) is not touched.
fn ensure_host_header(conn: &ConnInfo, req: &mut Request) {
    if conn.direction() == super::Direction::Outbound
        && !req.host.is_empty()
        && !req.headers.contains("host")
    {
        let value = super::host_port(&req.scheme, &req.host, req.port);
        req.headers.add("Host", value);
    }
}

/// An upstream response body, not read yet.
pub(crate) enum UpstreamBody {
    /// HTTP/1: the connection it comes on.
    H1 {
        up: Buffered,
        key: UpstreamKey,
        /// The address it reached.
        peer: IpAddr,
        framing: h1::Framing,
        reader: h1::BodyReader,
        reusable: bool,
    },
    /// HTTP/2: the stream, and the task still sending the request body.
    H2 {
        recv: h2::RecvStream,
        headers: Headers,
        _sending: Option<super::h2::AbortOnDrop>,
        /// The stream slot on the pooled session, held while the body is.
        _lease: H2Lease,
        /// Flow-control credit not yet returned for the last piece.
        unreleased: usize,
    },
}

impl UpstreamBody {
    fn h1(
        head: upstream::H1Head,
        up: Buffered,
        key: &UpstreamKey,
        peer: IpAddr,
    ) -> (Response, Self) {
        let body = Self::H1 {
            up,
            key: key.clone(),
            peer,
            framing: head.framing,
            reader: h1::BodyReader::new(head.framing),
            reusable: head.reusable,
        };
        (head.response, body)
    }

    fn h2(
        resp: Response,
        recv: h2::RecvStream,
        sending: Option<super::h2::AbortOnDrop>,
        lease: H2Lease,
    ) -> (Response, Self) {
        let headers = resp.headers.clone();
        let body = Self::H2 {
            recv,
            headers,
            _sending: sending,
            _lease: lease,
            unreleased: 0,
        };
        (resp, body)
    }

    /// The next piece of the body; `None` at its end. An HTTP/2 piece's
    /// flow-control credit goes back only when the next one is asked
    /// for, that is once the piece has been passed on: the upstream never
    /// gets further ahead of the client than its window.
    pub(crate) async fn next(&mut self) -> Result<Option<Bytes>, String> {
        match self {
            Self::H1 { up, reader, .. } => reader.next(up).await.map_err(|e| e.to_string()),
            Self::H2 {
                recv, unreleased, ..
            } => {
                if *unreleased > 0 {
                    let _ = recv.flow_control().release_capacity(*unreleased);
                    *unreleased = 0;
                }
                match recv.data().await {
                    None => Ok(None),
                    Some(Ok(chunk)) => {
                        *unreleased = chunk.len();
                        Ok(Some(chunk))
                    }
                    Some(Err(e)) => Err(e.to_string()),
                }
            }
        }
    }

    /// Read the whole body (the buffered path), capped at `max` and
    /// reserved on `budget`.
    async fn read_all(
        &mut self,
        max: usize,
        budget: &mut super::budget::Reservation,
    ) -> Result<Vec<u8>, UpstreamError> {
        match self {
            Self::H1 {
                up,
                framing,
                reader,
                ..
            } => {
                let limit = budget.limit();
                let body = h1::read_body(up, *framing, max, budget)
                    .await
                    .map_err(|e| match e {
                        h1::ReadError::BodyTooLarge => {
                            UpstreamError::ResponseBodyTooLarge { limit: max }
                        }
                        h1::ReadError::BudgetExhausted => {
                            UpstreamError::BodyBudgetExhausted { limit }
                        }
                        other => UpstreamError::Protocol(other.to_string()),
                    })?;
                *reader = h1::BodyReader::new(h1::Framing::Length(0));
                Ok(body)
            }
            Self::H2 { recv, headers, .. } => {
                super::h2::read_response_body(recv, headers, max, budget).await
            }
        }
    }

    /// The body has been read whole: an HTTP/1 connection goes back to
    /// the pool when it can carry another request (its response framed
    /// and read to the last byte, so nothing of it is left for the next
    /// exchange to read), or comes back for a `101` upgrade.
    pub(crate) fn finish(self, status: u16, pool: &UpstreamPool) -> Option<Buffered> {
        match self {
            Self::H1 {
                up,
                key,
                peer,
                reusable,
                reader,
                ..
            } => {
                if status == 101 {
                    return Some(up);
                }
                if reusable && reader.is_done() {
                    pool.put_h1(&key, up, peer);
                }
                None
            }
            Self::H2 { .. } => None,
        }
    }
}

/// Run `req` through the handler and, when it is forwarded, the upstream.
pub(crate) async fn exchange<H: FlowHandler>(
    shared: &Shared<H>,
    conn: &ConnInfo,
    mut req: Request,
    alpn_offers: &[Vec<u8>],
    resp_budget: &mut super::budget::Reservation,
) -> Exchanged<H::Flow> {
    let handler = &*shared.handler;
    strip_h2c(&mut req);
    if let Some(resp) = handler.intercept(conn, &mut req).await {
        return Exchanged::Done(resp);
    }
    let mut flow = match handler.request(conn, &mut req).await {
        RequestAction::Respond(resp) => return Exchanged::Done(resp),
        RequestAction::Forward(flow) => flow,
    };
    let websocket = is_websocket_request(&req);
    if websocket {
        // Messages are relayed whole and uncompressed; an extension the
        // relay does not implement must not be negotiated.
        req.headers.remove("sec-websocket-extensions");
    }
    ensure_host_header(conn, &mut req);
    let max = shared.settings.load().max_body;
    let tls = req.scheme == "https";
    let offers: Vec<Vec<u8>> = if !tls || !conn.tls {
        Vec::new()
    } else if websocket && !alpn_offers.is_empty() {
        // A WebSocket upgrade needs HTTP/1 upstream.
        vec![b"http/1.1".to_vec()]
    } else {
        alpn_offers.to_vec()
    };
    let key = UpstreamKey {
        inbound: UpstreamKey::inbound(conn.listener),
        tls,
        host: req.host.clone(),
        port: req.port,
        // In the host's spelling (a handler other than the pipeline may
        // not have canonicalised it).
        sni: upstream_sni(&req).map(|sni| super::canonical_host(&sni).unwrap_or(sni)),
        alpn: offers,
        epoch: handler.upstream_epoch(),
    };
    let (mut resp, mut body) = match send(shared, conn, &mut req, &key).await {
        Ok(ok) => ok,
        Err(err) => return Exchanged::Done(handler.upstream_error(conn, flow, &req, &err)),
    };
    // A body the handler does not need whole is relayed as it arrives.
    if resp.status != 101
        && h1::response_has_body(&req.method, resp.status)
        && h1::plain_transfer_coding(&resp.headers)
        && let Some(stream) = handler
            .response_head(conn, &mut flow, &mut req, &mut resp)
            .await
    {
        return Exchanged::Stream {
            resp,
            flow,
            stream,
            body,
        };
    }
    match body.read_all(max, resp_budget).await {
        Ok(bytes) => resp.body = bytes,
        Err(err) => return Exchanged::Done(handler.upstream_error(conn, flow, &req, &err)),
    }
    let upgraded = body.finish(resp.status, &shared.pool);
    handler.response(conn, &mut flow, &mut req, &mut resp).await;
    if resp.status == 101 {
        if let (true, Some(upstream)) = (is_websocket(&req, &resp), upgraded) {
            return Exchanged::Upgrade {
                resp,
                flow,
                req,
                upstream,
            };
        }
        handler.flow_end(conn, flow, FlowEnd::Completed);
        return Exchanged::RawUpgrade(resp);
    }
    handler.flow_end(conn, flow, FlowEnd::Completed);
    Exchanged::Done(resp)
}

/// Send on a pooled connection when there is one (moving on to a fresh
/// connection when a pooled one turns out dead), else on a new one; the
/// response head and its unread body.
async fn send<H: FlowHandler>(
    shared: &Shared<H>,
    conn: &ConnInfo,
    req: &mut Request,
    key: &UpstreamKey,
) -> Result<(Response, UpstreamBody), UpstreamError> {
    let pool = &*shared.pool;
    let target = ConnectTarget {
        host: req.host.clone(),
        port: req.port,
        sni: key.sni.clone(),
        purpose: ConnectPurpose::Http,
    };
    // The peer guard again, for the address a pooled connection reached:
    // the rules may have changed since it was opened.
    let vet = |peer: IpAddr| shared.handler.may_reuse(conn, &target, peer);
    if let Some(lease) = pool.h2(key, vet) {
        match super::h2::send_head(&lease.sender, req).await {
            Ok((resp, recv, sending)) => return Ok(UpstreamBody::h2(resp, recv, sending, lease)),
            Err(UpstreamError::Protocol(_)) => pool.forget_h2(key, &lease),
            Err(other) => return Err(other),
        }
    }
    // A few pooled HTTP/1 connections at most: one that died since the
    // idle check is rare, and each costs a round trip to find out.
    for _ in 0..3 {
        let Some((mut up, peer)) = pool.take_h1(key, vet) else {
            break;
        };
        match upstream::send_h1_head(&mut up, req).await {
            Ok(head) => return Ok(UpstreamBody::h1(head, up, key, peer)),
            Err((_, true)) => {}
            Err((err, false)) => return Err(err),
        }
    }
    let (opened, peer) = upstream::open(
        &*shared.handler,
        conn,
        &shared.upstream_tls,
        &target,
        key.tls,
        &key.alpn,
    )
    .await?;
    match opened {
        UpstreamConn::H2(sender) => {
            let lease = pool.put_h2(key, sender, peer);
            match super::h2::send_head(&lease.sender, req).await {
                Ok((resp, recv, sending)) => Ok(UpstreamBody::h2(resp, recv, sending, lease)),
                Err(err) => {
                    pool.forget_h2(key, &lease);
                    Err(err)
                }
            }
        }
        UpstreamConn::H1(mut up) => {
            let head = upstream::send_h1_head(&mut up, req)
                .await
                .map_err(|(err, _)| err)?;
            Ok(UpstreamBody::h1(head, up, key, peer))
        }
    }
}

/// Drive a streamed response until it has a piece for the client:
/// upstream chunks go in only while it has nothing to give. `None` once
/// the body is complete. What the stream holds back is kept reserved on
/// the body budget.
pub(crate) async fn next_piece(
    stream: &mut dyn ResponseStream,
    body: &mut UpstreamBody,
    ended: &mut bool,
    held: &mut super::budget::Reservation,
) -> Result<Option<Bytes>, StreamOutcome> {
    loop {
        match stream.next_out() {
            Err(reason) => return Err(StreamOutcome::Refused(reason)),
            Ok(Some(piece)) => return Ok(Some(piece)),
            Ok(None) if *ended => return Ok(None),
            Ok(None) => {}
        }
        match body.next().await {
            Ok(Some(chunk)) => stream.push(chunk),
            Ok(None) => {
                *ended = true;
                stream.end();
            }
            Err(e) => return Err(StreamOutcome::UpstreamFailed(e)),
        }
        let now = stream.held();
        if !held.grow_to(now).await {
            return Err(StreamOutcome::Refused(
                UpstreamError::BodyBudgetExhausted {
                    limit: held.limit(),
                }
                .to_string(),
            ));
        }
        held.shrink_to(now);
    }
}

/// How a streamed flow ended, for [`FlowHandler::flow_end`].
pub(crate) fn stream_flow_end(outcome: &StreamOutcome) -> FlowEnd {
    match outcome {
        StreamOutcome::Completed => FlowEnd::Completed,
        StreamOutcome::ClientGone => FlowEnd::Aborted("client went away".into()),
        StreamOutcome::UpstreamFailed(reason) | StreamOutcome::Refused(reason) => {
            FlowEnd::Aborted(reason.clone())
        }
    }
}

/// Relay a streamed response to an HTTP/1 client; whether the connection
/// can carry another request.
#[allow(clippy::too_many_arguments)]
async fn relay_h1<H: FlowHandler>(
    shared: &Shared<H>,
    info: &ConnInfo,
    client: &mut Buffered,
    req_version: &str,
    resp: &Response,
    flow: H::Flow,
    mut stream: Box<dyn ResponseStream>,
    mut body: UpstreamBody,
) -> bool {
    let framing = if stream.passthrough() && resp.headers.contains("content-length") {
        h1::StreamFraming::Length
    } else if req_version == "HTTP/1.0" {
        h1::StreamFraming::Close
    } else {
        h1::StreamFraming::Chunked
    };
    let mut held = super::budget::Reservation::new(&shared.budget);
    let mut ended = false;
    let outcome = if client
        .write_all(&h1::encode_stream_head(resp, framing))
        .await
        .is_err()
    {
        StreamOutcome::ClientGone
    } else {
        loop {
            match next_piece(&mut *stream, &mut body, &mut ended, &mut held).await {
                Ok(Some(piece)) => {
                    if h1::write_piece(client, &piece, framing).await.is_err() {
                        break StreamOutcome::ClientGone;
                    }
                }
                Ok(None) => {
                    if h1::write_end(client, framing).await.is_err() {
                        break StreamOutcome::ClientGone;
                    }
                    break StreamOutcome::Completed;
                }
                Err(outcome) => break outcome,
            }
        }
    };
    let completed = outcome == StreamOutcome::Completed;
    let end = stream_flow_end(&outcome);
    stream.close(outcome);
    shared.handler.flow_end(info, flow, end);
    if completed {
        let _ = body.finish(resp.status, &shared.pool);
    }
    completed && framing != h1::StreamFraming::Close
}

/// Serve one accepted TCP connection.
pub(crate) async fn handle<H: FlowHandler>(
    shared: Arc<Shared<H>>,
    stream: TcpStream,
    listener: ListenerKind,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    server_addr: Option<ServerAddr>,
) {
    let _ = stream.set_nodelay(true);
    let info = ConnInfo {
        id: NEXT_CONN.fetch_add(1, Ordering::Relaxed),
        listener,
        client_addr,
        local_addr,
        server_addr,
        via_connect: false,
        sni: None,
        tls: false,
        alpn: None,
    };
    let client = Buffered::new(Box::new(stream));
    match listener {
        ListenerKind::Regular => {
            serve_h1(shared, Arc::new(info), client, Arc::new(Vec::new())).await;
        }
        ListenerKind::Transparent => intercept(shared, info, client).await,
        ListenerKind::Reverse => reverse(shared, info, client).await,
    }
}

fn log(conn: &ConnInfo, message: &str) {
    eprintln!(
        "agentcage-egress: conn {} from {}: {message}",
        conn.id, conn.client_addr
    );
}

/// What the first client bytes turned out to be.
enum Peeked {
    Tls(ClientHello),
    Http { host_header: Option<String> },
    Other,
}

/// Read until the protocol is known (and, for plaintext HTTP, the `Host`
/// header has been seen). `None` when the client closed first.
async fn peek(client: &mut Buffered) -> Option<Peeked> {
    let mut eof = false;
    loop {
        let data = &client.buf[..];
        if detect::starts_like_tls(data) {
            match detect::parse_client_hello(data) {
                Ok(Some(hello)) => return Some(Peeked::Tls(hello)),
                // A broken hello still goes to the TLS handshake, which
                // fails it.
                Err(_) => return Some(Peeked::Tls(ClientHello::default())),
                Ok(None) if eof => return Some(Peeked::Tls(ClientHello::default())),
                Ok(None) => {}
            }
        } else if data.len() >= 3 || eof {
            match detect::classify_plain(data, eof) {
                Plain::Other => return Some(Peeked::Other),
                Plain::Http => match detect::host_header(data) {
                    Ok(host_header) => return Some(Peeked::Http { host_header }),
                    Err(()) if eof || data.len() > h1::MAX_HEAD => {
                        return Some(Peeked::Http { host_header: None });
                    }
                    Err(()) => {}
                },
                Plain::NeedMore => {}
            }
        }
        if eof {
            return if client.buf.is_empty() {
                None
            } else {
                Some(Peeked::Other)
            };
        }
        match client.fill().await {
            Ok(0) => eof = true,
            Ok(_) => {}
            Err(_) => return None,
        }
    }
}

/// The transparent listener and the inside of a `CONNECT` tunnel.
async fn intercept<H: FlowHandler>(
    shared: Arc<Shared<H>>,
    mut info: ConnInfo,
    mut client: Buffered,
) {
    let Some(peeked) = peek(&mut client).await else {
        return;
    };
    let Some(server) = info.server_addr.clone() else {
        log(&info, "no destination address; closing");
        return;
    };
    if let Peeked::Tls(hello) = &peeked {
        info.sni = hello.sni.clone().filter(|s| !s.is_empty());
    }
    let host_header = match &peeked {
        Peeked::Http { host_header } => host_header.clone(),
        _ => None,
    };
    if let Some(resolved) =
        passthrough_decision(&shared, &info, &server, host_header.as_deref()).await
    {
        splice(&shared, &info, &server, resolved, client).await;
        return;
    }
    match peeked {
        Peeked::Other => {
            shared.handler.tcp_bypass(&info);
        }
        Peeked::Http { .. } => {
            serve_h1(shared, Arc::new(info), client, Arc::new(Vec::new())).await;
        }
        Peeked::Tls(hello) => {
            terminate_tls(shared, info, client, &hello, true).await;
        }
    }
}

/// Whether to splice, and to which addresses: `Some(None)` dials the
/// destination by name, `Some(Some(addrs))` dials those vetted addresses.
async fn passthrough_decision<H: FlowHandler>(
    shared: &Shared<H>,
    info: &ConnInfo,
    server: &ServerAddr,
    host_header: Option<&str>,
) -> Option<Option<Vec<IpAddr>>> {
    let handler = &*shared.handler;
    if handler.is_passthrough(info, &server.display()) {
        // The destination itself is a passthrough name (or address):
        // nothing for the cage to spoof.
        return Some(None);
    }
    let mut names: Vec<String> = Vec::new();
    if let Some(header) = host_header {
        let candidate = if header
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            header.to_string()
        } else {
            format!("{header}:{}", server.port)
        };
        if handler.is_passthrough(info, &candidate) {
            names.push(parse_authority(header).0);
        }
    }
    if let Some(sni) = &info.sni
        && handler.is_passthrough(info, &format!("{sni}:{}", server.port))
    {
        names.push(sni.clone());
    }
    if names.is_empty() {
        return None;
    }
    // Plan D4: a name the cage chose only earns a splice when the
    // destination is one of that name's addresses; otherwise the flow is
    // intercepted like any other.
    let dest = upstream::resolve(&server.host, server.port).await.ok()?;
    for name in names {
        let Ok(addrs) = upstream::resolve(&name, server.port).await else {
            continue;
        };
        let common: Vec<IpAddr> = dest
            .iter()
            .copied()
            .filter(|ip| addrs.contains(ip))
            .collect();
        if !common.is_empty() {
            return Some(Some(common));
        }
        log(
            info,
            &format!(
                "passthrough refused for {name}: destination {} is not one of its addresses; intercepting",
                server.display()
            ),
        );
    }
    None
}

async fn splice<H: FlowHandler>(
    shared: &Shared<H>,
    info: &ConnInfo,
    server: &ServerAddr,
    resolved: Option<Vec<IpAddr>>,
    client: Buffered,
) {
    let target = ConnectTarget {
        host: server.host.clone(),
        port: server.port,
        sni: info.sni.clone(),
        purpose: ConnectPurpose::Passthrough,
    };
    let mut up = match upstream::connect_vetted(&*shared.handler, info, &target, resolved).await {
        Ok(up) => up,
        Err(e) => {
            log(info, &format!("passthrough to {}: {e}", server.display()));
            return;
        }
    };
    let mut client = client.into_io();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
}

/// Terminate the client's TLS and serve what is inside. `sniff` makes a
/// session without an HTTP ALPN go through plaintext detection (a non-HTTP
/// payload is a bypass); reverse listeners serve HTTP regardless.
async fn terminate_tls<H: FlowHandler>(
    shared: Arc<Shared<H>>,
    mut info: ConnInfo,
    client: Buffered,
    hello: &ClientHello,
    sniff: bool,
) {
    let mut names = vec![match &info.sni {
        Some(sni) => LeafName::parse(sni),
        None => LeafName::Ip(info.local_addr.ip()),
    }];
    if let Some(server) = &info.server_addr {
        names.push(LeafName::parse(&server.host));
    }
    let leaf = match shared.ca.leaf(&names) {
        Ok(leaf) => leaf,
        Err(e) => {
            log(&info, &format!("cannot mint a certificate: {e}"));
            return;
        }
    };
    let chosen = detect::choose_alpn(&hello.alpn);
    // Only a session with an SNI is resumable: rustls binds a ticket to
    // the SNI it was issued under, and without one the leaf is minted for
    // whatever address the client happened to reach.
    let tickets = info.sni.as_ref().and(shared.tickets.as_ref());
    let config = match server_config(leaf, chosen, !hello.alpn.is_empty(), tickets) {
        Ok(config) => config,
        Err(e) => {
            log(&info, &format!("TLS config: {e}"));
            return;
        }
    };
    let stream = match tokio_rustls::TlsAcceptor::from(config)
        .accept(client.into_io())
        .await
    {
        Ok(stream) => stream,
        Err(e) => {
            log(&info, &format!("client TLS handshake failed: {e}"));
            return;
        }
    };
    info.tls = true;
    info.alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let offers = Arc::new(hello.alpn.clone());
    let io: BoxIo = Box::new(stream);
    match info.alpn.as_deref() {
        Some(b"h2") => super::h2::serve(shared, Arc::new(info), io, offers).await,
        Some(_) => serve_h1(shared, Arc::new(info), Buffered::new(io), offers).await,
        None if !sniff => serve_h1(shared, Arc::new(info), Buffered::new(io), offers).await,
        None => {
            let mut inner = Buffered::new(io);
            match peek(&mut inner).await {
                None => {}
                Some(Peeked::Http { .. }) => serve_h1(shared, Arc::new(info), inner, offers).await,
                Some(_) => shared.handler.tcp_bypass(&info),
            }
        }
    }
}

async fn reverse<H: FlowHandler>(shared: Arc<Shared<H>>, mut info: ConnInfo, mut client: Buffered) {
    while client.buf.len() < 3 {
        match client.fill().await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    if detect::starts_like_tls(&client.buf) {
        let hello = loop {
            match detect::parse_client_hello(&client.buf) {
                Ok(Some(hello)) => break hello,
                Ok(None) => match client.fill().await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                },
                Err(_) => break ClientHello::default(),
            }
        };
        info.sni = hello.sni.clone().filter(|s| !s.is_empty());
        terminate_tls(shared, info, client, &hello, false).await;
    } else {
        serve_h1(shared, Arc::new(info), client, Arc::new(Vec::new())).await;
    }
}

pub(crate) fn error_response(status: u16, message: &str) -> Response {
    let mut resp = super::make_response(
        status,
        &[("Connection", "close"), ("Content-Type", "text/plain")],
        message.as_bytes().to_vec(),
    );
    resp.headers.0.retain(|(k, _)| k != b"content-length");
    resp.headers
        .add("content-length", resp.body.len().to_string());
    resp
}

/// A response whose body ends only when the connection does.
fn close_delimited(resp: &Response) -> bool {
    resp.headers
        .get("transfer-encoding")
        .is_some_and(|te| !te.to_ascii_lowercase().contains("chunked"))
}

/// The request's destination when it reached the forward proxy:
/// absolute-form names it; origin-form goes by `Host`.
fn forward_target(head: &h1::RequestHead) -> Result<(String, String, u16, String), String> {
    if let Some((scheme, rest)) = absolute_form(&head.target) {
        let scheme = scheme.to_ascii_lowercase();
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = parse_authority(authority);
        let port = match (port, scheme.as_str()) {
            (Some(p), _) => p,
            (None, "http") => 80,
            (None, "https") => 443,
            _ => return Err(format!("Bad HTTP request line: {:?}", head.target)),
        };
        if host.is_empty() || !matches!(scheme.as_str(), "http" | "https") {
            return Err(format!("Invalid request scheme: {scheme}"));
        }
        return Ok((scheme, host, port, path));
    }
    let Some(header) = head.headers.get("host") else {
        return Err("HTTP request has no host header, destination unknown.".into());
    };
    let (host, port) = parse_authority(&header);
    if host.is_empty() || host.contains(':') && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6())
    {
        return Err("HTTP request has no host header, destination unknown.".into());
    }
    Ok(("http".into(), host, port.unwrap_or(80), head.target.clone()))
}

/// A request target in absolute form, split into its scheme and the rest
/// (`http://h/p` → `("http", "h/p")`). Origin form (`/fetch?u=http://x`)
/// is not, however many `://` its query carries: only a target that
/// starts with a URI scheme is absolute.
fn absolute_form(target: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = target.split_once("://")?;
    let mut chars = scheme.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid.then_some((scheme, rest))
}

/// Whether `path` is a request path the pipeline accepts: origin-form
/// (`/a?b`), or `*` on `OPTIONS`. Anything else would change what
/// [`Request::url`] names once it is appended to the host: `@evil/x`
/// turns the host into userinfo, `:81/x` adds a port, `.evil/x` extends
/// the name.
pub(crate) fn valid_path(method: &str, path: &str) -> bool {
    path.starts_with('/') || (path == "*" && method.eq_ignore_ascii_case("OPTIONS"))
}

/// What the next HTTP/1 request on a connection turned out to be.
enum Next {
    /// A complete request, body read, with what its body holds against
    /// the body budget.
    Request(Request, super::budget::Reservation),
    /// `CONNECT` on the forward proxy.
    Connect(h1::RequestHead),
    /// The connection is over (closed, or answered with an error).
    Close,
}

async fn reply(client: &mut Buffered, resp: &Response, method: &str) {
    let _ = h1::write_response(client, resp, method).await;
}

/// Scheme, host, port and path of a request: from the request line on the
/// forward proxy, from the connection everywhere else (the transparent
/// listener, a tunnel, a reverse listener).
fn request_target(
    info: &ConnInfo,
    parsed: &h1::RequestHead,
    regular: bool,
) -> Result<(String, String, u16, String), String> {
    if regular {
        return forward_target(parsed);
    }
    let server = info.server_addr.clone().unwrap_or(ServerAddr {
        host: String::new(),
        port: 0,
    });
    let scheme = if info.listener != ListenerKind::Reverse && info.tls {
        "https"
    } else {
        "http"
    };
    let path = match absolute_form(&parsed.target) {
        Some((_, rest)) => rest
            .find('/')
            .map_or_else(|| "/".to_string(), |i| rest[i..].to_string()),
        None => parsed.target.clone(),
    };
    Ok((scheme.to_string(), server.host, server.port, path))
}

/// Read the next request off `client`, answering malformed, refused and
/// oversized requests directly.
async fn next_request<H: FlowHandler>(
    shared: &Shared<H>,
    info: &ConnInfo,
    client: &mut Buffered,
    settings: &TransportSettings,
) -> Next {
    let head = match h1::read_head(client).await {
        Ok(head) => head,
        Err(h1::ReadError::Eof | h1::ReadError::Io(_)) => return Next::Close,
        Err(e) => {
            reply(client, &error_response(400, &e.to_string()), "GET").await;
            return Next::Close;
        }
    };
    let parsed = match h1::parse_request_head(&head) {
        Ok(parsed) => parsed,
        Err(e) => {
            reply(client, &error_response(400, &e), "GET").await;
            return Next::Close;
        }
    };
    let regular = info.listener == ListenerKind::Regular && !info.via_connect;
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        if regular {
            return Next::Connect(parsed);
        }
        let msg = "the egress received an HTTP CONNECT request on a listener that is not the forward proxy";
        reply(client, &error_response(400, msg), "GET").await;
        return Next::Close;
    }
    let (scheme, host, port, path) = match request_target(info, &parsed, regular) {
        Ok(target) => target,
        Err(e) => {
            reply(client, &error_response(400, &e), "GET").await;
            return Next::Close;
        }
    };
    if !valid_path(&parsed.method, &path) {
        let msg = format!("Bad HTTP request line: {:?}", parsed.target);
        reply(client, &error_response(400, &msg), "GET").await;
        return Next::Close;
    }
    let mut req = Request {
        method: parsed.method,
        scheme,
        host,
        port,
        path,
        http_version: parsed.version,
        headers: parsed.headers,
        body: Vec::new(),
    };
    if regular && !settings.inspected_ports.contains(&port) {
        let refusal = Refusal::ForwardPort {
            host: req.host.clone(),
            port,
        };
        let resp = shared.handler.transport_refusal(info, Some(&req), &refusal);
        reply(client, &resp, &req.method).await;
        return Next::Close;
    }
    let framing = match h1::validate_framing(&req.headers, &req.http_version, None)
        .map_err(|e| {
            format!("Received {e} from client, refusing to prevent request smuggling attacks.")
        })
        .and_then(|()| h1::request_framing(&req.headers))
    {
        Ok(framing) => framing,
        Err(e) => {
            reply(client, &error_response(400, &e), "GET").await;
            return Next::Close;
        }
    };
    if req
        .headers
        .get("expect")
        .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
    {
        if client
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
        {
            return Next::Close;
        }
        req.headers.remove("expect");
    }
    read_request_body(shared, info, client, settings, framing, req).await
}

/// Read the body of `req` into it (reserving it on the body budget), or
/// refuse it: 413 over the cap, 503 over the budget, 400 malformed.
async fn read_request_body<H: FlowHandler>(
    shared: &Shared<H>,
    info: &ConnInfo,
    client: &mut Buffered,
    settings: &TransportSettings,
    framing: h1::Framing,
    mut req: Request,
) -> Next {
    let mut reservation = super::budget::Reservation::new(&shared.budget);
    match h1::read_body(client, framing, settings.max_body, &mut reservation).await {
        Ok(body) => {
            req.body = body;
            Next::Request(req, reservation)
        }
        Err(e @ (h1::ReadError::BudgetExhausted | h1::ReadError::BodyTooLarge)) => {
            let refusal = if matches!(e, h1::ReadError::BudgetExhausted) {
                Refusal::BodyBudgetExhausted {
                    limit: shared.budget.limit(),
                }
            } else {
                Refusal::RequestBodyTooLarge {
                    limit: settings.max_body,
                }
            };
            let resp = shared.handler.transport_refusal(info, Some(&req), &refusal);
            reply(client, &resp, &req.method).await;
            Next::Close
        }
        Err(h1::ReadError::Malformed(e)) => {
            reply(client, &error_response(400, &e), "GET").await;
            Next::Close
        }
        Err(_) => Next::Close,
    }
}

/// Serve HTTP/1 requests on `client` until it closes.
pub(crate) async fn serve_h1<H: FlowHandler>(
    shared: Arc<Shared<H>>,
    info: Arc<ConnInfo>,
    mut client: Buffered,
    alpn_offers: Arc<Vec<Vec<u8>>>,
) {
    loop {
        // Loaded per request, so a reload applies to the next request on a
        // kept-alive connection without disturbing it.
        let settings = shared.settings.load_full();
        let (req, _req_budget) = match next_request(&shared, &info, &mut client, &settings).await {
            Next::Request(req, reservation) => (req, reservation),
            Next::Connect(head) => {
                Box::pin(connect_tunnel(shared, &info, client, &head)).await;
                return;
            }
            Next::Close => return,
        };
        let close = h1::connection_close(&req.http_version, &req.headers);
        let method = req.method.clone();
        let version = req.http_version.clone();
        // Held until the response is written.
        let mut resp_budget = super::budget::Reservation::new(&shared.budget);
        match exchange(&shared, &info, req, &alpn_offers, &mut resp_budget).await {
            Exchanged::Done(resp) => {
                if h1::write_response(&mut client, &resp, &method)
                    .await
                    .is_err()
                {
                    return;
                }
                let resp_close = resp.http_version.starts_with("HTTP/1")
                    && h1::connection_close(&resp.http_version, &resp.headers);
                if close || resp_close || close_delimited(&resp) {
                    return;
                }
            }
            Exchanged::Upgrade {
                resp,
                flow,
                req,
                upstream,
            } => {
                if client
                    .write_all(&h1::encode_head_only(&resp))
                    .await
                    .is_err()
                {
                    shared.handler.flow_end(
                        &info,
                        flow,
                        FlowEnd::Aborted("client went away".into()),
                    );
                    return;
                }
                super::ws::relay(&shared, &info, flow, &req, client, upstream).await;
                return;
            }
            Exchanged::RawUpgrade(resp) => {
                let _ = client.write_all(&h1::encode_head_only(&resp)).await;
                shared.handler.tcp_bypass(&info);
                return;
            }
            Exchanged::Stream {
                resp,
                flow,
                stream,
                body,
            } => {
                let reusable = relay_h1(
                    &shared,
                    &info,
                    &mut client,
                    &version,
                    &resp,
                    flow,
                    stream,
                    body,
                )
                .await;
                let resp_close = resp.http_version.starts_with("HTTP/1")
                    && h1::connection_close(&resp.http_version, &resp.headers);
                if !reusable || close || resp_close {
                    return;
                }
            }
        }
    }
}

/// `CONNECT host:port` on the forward proxy: refuse a non-inspected port,
/// else answer `200 Connection established` and intercept the tunnel.
async fn connect_tunnel<H: FlowHandler>(
    shared: Arc<Shared<H>>,
    info: &ConnInfo,
    mut client: Buffered,
    head: &h1::RequestHead,
) {
    let (host, port) = parse_authority(&head.target);
    let Some(port) = port.filter(|_| !host.is_empty()) else {
        let msg = format!(
            "Bad HTTP request line: {:?}",
            format!("{} {} {}", head.method, head.target, head.version)
        );
        let _ = client
            .write_all(&h1::encode_response(&error_response(400, &msg), "GET"))
            .await;
        return;
    };
    if !shared.settings.load().inspected_ports.contains(&port) {
        let req = Request {
            method: head.method.clone(),
            scheme: String::new(),
            host: host.clone(),
            port,
            path: String::new(),
            http_version: head.version.clone(),
            headers: head.headers.clone(),
            body: Vec::new(),
        };
        let resp = shared.handler.transport_refusal(
            info,
            Some(&req),
            &Refusal::ForwardPort { host, port },
        );
        let _ = client
            .write_all(&h1::encode_response(&resp, "CONNECT"))
            .await;
        return;
    }
    let established = format!("{} 200 Connection established\r\n\r\n", head.version);
    if client.write_all(established.as_bytes()).await.is_err() {
        return;
    }
    while client.buf.starts_with(b"\r") || client.buf.starts_with(b"\n") {
        let _ = client.buf.split_to(1);
    }
    let mut tunnel = info.clone();
    tunnel.server_addr = Some(ServerAddr { host, port });
    tunnel.via_connect = true;
    intercept(shared, tunnel, client).await;
}

#[cfg(test)]
mod tests {
    use super::{
        ConnInfo, ListenerKind, ServerAddr, absolute_form, ensure_host_header, upstream_sni,
    };
    use crate::message::Request;

    fn tunnel(listener: ListenerKind, sni: &str) -> ConnInfo {
        ConnInfo {
            id: 1,
            listener,
            client_addr: "127.0.0.1:1".parse().unwrap(),
            local_addr: "127.0.0.1:2".parse().unwrap(),
            server_addr: Some(ServerAddr {
                host: "allowed.example".into(),
                port: 443,
            }),
            via_connect: true,
            sni: Some(sni.into()),
            tls: true,
            alpn: None,
        }
    }

    fn request(scheme: &str, port: u16) -> Request {
        Request {
            scheme: scheme.into(),
            host: "allowed.example".into(),
            port,
            ..Request::default()
        }
    }

    #[test]
    fn the_upstream_tls_name_is_the_request_host_never_the_client_sni() {
        // The request still goes to the CONNECT target and the client's
        // ClientHello named somewhere else.
        let req = request("https", 443);
        assert_eq!(upstream_sni(&req).as_deref(), Some("allowed.example"));
        assert_eq!(upstream_sni(&request("http", 80)), None);
    }

    #[test]
    fn an_outbound_request_without_a_host_header_gets_the_authorised_one() {
        let conn = tunnel(ListenerKind::Regular, "attacker.example");
        let mut req = request("https", 443);
        req.headers.add("X-First", "1");
        ensure_host_header(&conn, &mut req);
        assert_eq!(
            req.headers.to_strings(),
            [
                ("X-First".to_string(), "1".to_string()),
                ("Host".to_string(), "allowed.example".to_string()),
            ],
            "appended; what the client sent is untouched"
        );
        // A non-default port is named, and a Host the client sent stays.
        let mut req = request("https", 8443);
        ensure_host_header(&conn, &mut req);
        assert_eq!(
            req.headers.get("host").as_deref(),
            Some("allowed.example:8443")
        );
        let mut req = request("https", 443);
        req.headers.add("hOsT", "allowed.example");
        ensure_host_header(&conn, &mut req);
        assert_eq!(req.headers.0.len(), 1);
        assert_eq!(req.headers.0[0].0, b"hOsT");
        // Inbound requests go to the cage as they came.
        let mut req = request("http", 8080);
        ensure_host_header(&tunnel(ListenerKind::Reverse, ""), &mut req);
        assert!(!req.headers.contains("host"));
    }

    #[test]
    fn only_a_leading_scheme_makes_a_target_absolute() {
        assert_eq!(absolute_form("http://h/p"), Some(("http", "h/p")));
        assert_eq!(absolute_form("HTTPS://h"), Some(("HTTPS", "h")));
        // A URL in the query of an origin-form target is just a query.
        assert_eq!(absolute_form("/fetch?url=http://httpbin.org/get"), None);
        assert_eq!(absolute_form("/a://b"), None);
        assert_eq!(absolute_form("*"), None);
    }
}
