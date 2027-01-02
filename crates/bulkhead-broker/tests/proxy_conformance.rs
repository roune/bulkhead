//! Stage 2 broker conformance: revocation, canary, pinning, fail-closed audit,
//! and budget accounting over real loopback sockets.

mod support;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bulkhead_broker::ReverseProxy;
use bulkhead_broker::upstream::tls_config_with_roots;
use bulkhead_core::{
    AuditError, AuditEvent, AuditEventKind, AuditPermit, AuditSink, BoxFuture, Decision,
    DecisionReason, PolicyMode, RevocationReason, TrafficClass, TripwireKind,
    UsageExtractionStatus,
};
use bulkhead_watch::audit::{AuditSinkConfig, AuditWriterBackend, JsonlAuditSink};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};

use support::*;

const KIB: usize = 1024;

fn data(bytes: impl Into<Bytes>) -> Frame<Bytes> {
    Frame::data(bytes.into())
}

fn sse_response(body: ChannelBody) -> Response<TestBody> {
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(body.into())
        .unwrap()
}

/// Upstream whose streams emit one tick per broadcast message.
async fn ticking_upstream() -> (Upstream, broadcast::Sender<&'static str>) {
    let (ticks, _) = broadcast::channel::<&'static str>(64);
    let source = ticks.clone();
    let upstream = Upstream::start(move |_req| {
        let mut ticks = source.subscribe();
        async move {
            let (tx, body) = channel_body();
            tokio::spawn(async move {
                while let Ok(tick) = ticks.recv().await {
                    if tx.send(data(tick)).await.is_err() {
                        break;
                    }
                }
            });
            sse_response(body)
        }
    })
    .await;
    (upstream, ticks)
}

/// Opens an active stream and returns a task collecting everything it yields.
async fn open_stream(
    session: &Session,
) -> (
    mpsc::UnboundedReceiver<Bytes>,
    tokio::task::JoinHandle<bool>,
) {
    let mut client = session.client().await;
    let request = Request::get("/open/stream");
    let mut body = client.send(request, "").await.unwrap().into_body();
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let _client = client;
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    let _ = tx.send(frame.into_data().unwrap());
                }
                Some(Err(_)) => return true,
                None => return false,
            }
        }
    });
    (rx, task)
}

// -- Revocation -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_cuts_every_active_stream_with_zero_later_chunks() {
    let mut latencies = Vec::new();
    for _ in 0..10 {
        let (upstream, ticks) = ticking_upstream().await;
        let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
        let mut streams = Vec::new();
        for _ in 0..8 {
            streams.push(open_stream(&session).await);
        }
        for tick in ["pre-1;", "pre-2;", "pre-3;"] {
            ticks.send(tick).unwrap();
        }
        for (rx, _) in &mut streams {
            let mut seen = Vec::new();
            while seen.len() < 18 {
                seen.extend_from_slice(&rx.recv().await.unwrap());
            }
            assert_eq!(seen, b"pre-1;pre-2;pre-3;");
        }

        let started = Instant::now();
        let revocation = session
            .proxy
            .lease()
            .revoke_now(RevocationReason::OperatorCancel)
            .unwrap();
        latencies.push(started.elapsed());
        assert!(revocation.phase1 <= started.elapsed());
        for _ in 0..5 {
            let _ = ticks.send("post;");
        }

        for (mut rx, task) in streams {
            let aborted = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("stream must be cut")
                .unwrap();
            assert!(aborted, "a cut stream must not look like a clean end");
            assert!(
                rx.recv().await.is_none(),
                "chunk delivered after revocation"
            );
        }
        assert!(session.proxy.lease().credentials_evicted());
        eventually("upstream sockets close", || {
            upstream.open.load(Ordering::SeqCst) == 0
        })
        .await;

        let events = session.finish().await;
        let records = requests(&events);
        assert_eq!(records.len(), 8);
        for record in records {
            assert_eq!(
                record.decision,
                Decision::RevokedMidStream {
                    reason: DecisionReason::SessionRevokedStreamDropped,
                    upstream_complete: false,
                }
            );
            assert_eq!(record.bytes_ingress, 18);
        }
        assert!(events.iter().any(|e| matches!(
            e.kind,
            AuditEventKind::SessionRevoked {
                reason: RevocationReason::OperatorCancel,
                ..
            }
        )));
    }
    latencies.sort();
    let median = latencies[latencies.len() / 2];
    assert!(median < Duration::from_millis(1), "Phase 1 took {median:?}");
}

/// Upstreams that never stop writing: every byte they emit after `revoke_now`
/// returns is tagged, and no client may ever see the tag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_byte_produced_after_revocation_reaches_a_client() {
    for _ in 0..20 {
        let revoked = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&revoked);
        let upstream = Upstream::start(move |_req| {
            let flag = Arc::clone(&flag);
            async move {
                let (tx, body) = channel_body();
                tokio::spawn(async move {
                    loop {
                        let chunk = if flag.load(Ordering::SeqCst) {
                            "POST"
                        } else {
                            "...."
                        };
                        if tx.send(data(chunk)).await.is_err() {
                            break;
                        }
                    }
                });
                sse_response(body)
            }
        })
        .await;
        let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
        let mut streams = Vec::new();
        for _ in 0..6 {
            streams.push(open_stream(&session).await);
        }
        // Revoke only once every stream is demonstrably mid-flight.
        let mut seen = Vec::new();
        for (rx, _) in &mut streams {
            seen.push(rx.recv().await.unwrap().to_vec());
        }
        session
            .proxy
            .lease()
            .revoke_now(RevocationReason::OperatorCancel);
        revoked.store(true, Ordering::SeqCst);

        for ((mut rx, task), mut seen) in streams.into_iter().zip(seen) {
            task.await.unwrap();
            while let Some(chunk) = rx.recv().await {
                seen.extend_from_slice(&chunk);
            }
            assert!(!seen.contains(&b'P'), "post-revocation bytes delivered");
        }
        session.finish().await;
    }
}

#[tokio::test]
async fn revocation_drops_idle_keep_alive_sockets_and_the_listener() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let response = client.send(Request::get("/open/a"), "").await.unwrap();
    assert_eq!(text(response).await, "ok");
    assert_eq!(upstream.open.load(Ordering::SeqCst), 1, "pooled connection");

    session
        .proxy
        .lease()
        .revoke_now(RevocationReason::OperatorCancel);
    assert!(client.closed().await, "idle keep-alive socket must close");
    eventually("pooled upstream socket closes", || {
        upstream.open.load(Ordering::SeqCst) == 0
    })
    .await;
    let addr = session.proxy.local_addr();
    eventually("listener closes", || {
        std::net::TcpStream::connect(addr).is_err()
    })
    .await;
    assert_eq!(upstream.hits(), 1);
    session.finish().await;
}

#[tokio::test]
async fn revocation_abandons_a_request_waiting_on_the_upstream() {
    let upstream = Upstream::start(|_req| std::future::pending()).await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let request = session.llm();
    let pending = tokio::spawn(async move { client.send(request, "{}").await.is_err() });
    eventually("request reaches upstream", || upstream.hits() == 1).await;
    session.proxy.lease().revoke_now(RevocationReason::Timeout);
    assert!(pending.await.unwrap());
    // Interrupted by us, not failed by the upstream: the charge stands.
    assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 1);
    let events = session.finish().await;
    assert!(matches!(
        requests(&events)[0].decision,
        Decision::RevokedMidStream { .. }
    ));
}

// -- Credential swap --------------------------------------------------------

#[tokio::test]
async fn placeholder_is_swapped_and_client_auth_never_forwarded() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let request = session
        .llm()
        .header("authorization", "Bearer attacker-owned-key")
        .header("x-bulkhead-forged", "1")
        .header("connection", "x-hop")
        .header("x-hop", "1")
        .header("x-kept", "yes");
    let response = client.send(request, "{\"a\":1}").await.unwrap();
    assert_eq!(response.status(), 200);

    let scm = Request::get("/scm/repos/x?q=1").header(
        "authorization",
        format!("Bearer {}", session.placeholder("scm")),
    );
    let mut second = session.client().await;
    assert_eq!(second.send(scm, "").await.unwrap().status(), 200);

    assert!(upstream.saw(&format!("x-api-key: {SECRET}")));
    assert!(upstream.saw(&format!("authorization: Bearer {SECRET}")));
    assert!(upstream.saw("GET /repos/x?q=1 HTTP/1.1"));
    assert!(upstream.saw(&format!("host: {}", upstream.addr)));
    assert!(upstream.saw("x-kept: yes"));
    assert!(upstream.saw("{\"a\":1}"));
    for leaked in ["bk_ph_v1_", "attacker-owned-key", "x-hop", "x-bulkhead"] {
        assert!(!upstream.saw(leaked), "{leaked} reached the upstream");
    }

    let events = session.finish().await;
    let record = requests(&events)[0];
    assert_eq!(record.credential_slot.as_ref().unwrap().as_str(), "llm");
    assert_eq!(
        record.stream_outcome,
        Some(DecisionReason::UpstreamCompleted)
    );
    assert_eq!((record.bytes_egress, record.bytes_ingress), (7, 2));
    let t = record.timings;
    let marks = [
        t.t_recv_us,
        t.t_send_upstream_us.unwrap(),
        t.t_first_byte_us.unwrap(),
        t.t_finish_us,
    ];
    assert!(marks.is_sorted(), "{marks:?}");
}

#[tokio::test]
async fn missing_or_foreign_auth_is_rejected_without_burning_budget() {
    let upstream = Upstream::echo_ok().await;
    for mode in ["enforce", "audit"] {
        let toml = policy(
            &format!("http://{}", upstream.addr),
            &format!("mode = \"{mode}\""),
        );
        let session = Session::start(&toml).await;
        let mut client = session.client().await;
        let bare = Request::post("/llm/v1/messages");
        let foreign = Request::post("/llm/v1/messages").header("x-api-key", "sk-someone-elses");
        for request in [bare, foreign] {
            let response = client.send(request, "{}").await.unwrap();
            assert_eq!(response.status(), 401);
            assert_eq!(
                header(&response, "x-bulkhead-reason"),
                "missing_placeholder"
            );
            assert_eq!(header(&response, "x-bulkhead-rule"), "llm-messages");
            assert_ne!(header(&response, "x-bulkhead-event-id"), "<absent>");
            text(response).await;
        }
        assert!(!session.proxy.lease().is_revoked());
        assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 0);
        let traffic = session.proxy.traffic_summary();
        assert_eq!(traffic[&TrafficClass::Llm].policy_denied_calls, 2);
        session.finish().await;
    }
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn expired_credentials_are_renewed_and_released_with_the_session() {
    let upstream = Upstream::echo_ok().await;
    let provider = Arc::new(VendingProvider::default());
    let seam = Arc::clone(&provider);
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let session = Session::start_with(&toml, |c| c.providers = vec![seam]).await;
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 200);
    // Two slots resolve at startup; the third value is the renewal.
    assert!(upstream.saw("x-api-key: vended-2"));
    session
        .proxy
        .lease()
        .revoke_now(RevocationReason::OperatorCancel);
    session.finish().await;
    assert_eq!(provider.released.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failed_renewal_sends_nothing_and_refunds_the_call() {
    let upstream = Upstream::echo_ok().await;
    let provider = Arc::new(VendingProvider::default());
    let seam = Arc::clone(&provider);
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let session = Session::start_with(&toml, |c| c.providers = vec![seam]).await;
    provider.down.store(true, Ordering::SeqCst);
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(
        header(&response, "x-bulkhead-reason"),
        "credential_unavailable"
    );
    assert_eq!(upstream.hits(), 0);
    assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 0);
    session.finish().await;
}

#[tokio::test]
async fn a_failed_start_releases_credentials_already_vended() {
    let provider = Arc::new(VendingProvider {
        broken: Some("scm"),
        ..VendingProvider::default()
    });
    let lease = lease();
    let backend = FaultyBackend {
        armed: Arc::default(),
        stalled: Arc::default(),
    };
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).unwrap();
    let mut config = config(lease, &policy("https://api.example.com", ""), &sink);
    config.providers = vec![Arc::clone(&provider) as _];
    assert!(ReverseProxy::start(config).await.is_err());
    assert_eq!(provider.resolved.load(Ordering::SeqCst), 1);
    assert_eq!(provider.released.load(Ordering::SeqCst), 1);
}

/// An upstream honouring `TRACE` echoes the injected secret to the sandbox.
#[tokio::test]
async fn methods_that_reflect_or_tunnel_are_never_forwarded() {
    let upstream = Upstream::echo_ok().await;
    for mode in ["enforce", "audit"] {
        // Even a policy that lists the methods does not get them.
        let toml = policy(
            &format!("http://{}", upstream.addr),
            &format!("mode = \"{mode}\""),
        );
        let permissive = toml.replace(
            r#"methods = ["GET", "POST"], paths = ["/v1/messages"]"#,
            r#"methods = ["GET", "POST", "TRACE", "CONNECT"], paths = ["/v1/messages"]"#,
        );
        assert_ne!(toml, permissive);
        for toml in [&toml, &permissive] {
            let session = Session::start(toml).await;
            for method in ["TRACE", "trace", "CONNECT"] {
                let mut tcp = TcpStream::connect(session.proxy.local_addr())
                    .await
                    .unwrap();
                let request = format!(
                    "{method} /llm/v1/messages HTTP/1.1\r\nhost: {}\r\nx-api-key: {}\r\n\
                     connection: close\r\n\r\n",
                    session.proxy.local_addr(),
                    session.placeholder("llm")
                );
                tcp.write_all(request.as_bytes()).await.unwrap();
                let mut response = Vec::new();
                tcp.read_to_end(&mut response).await.unwrap();
                let response = String::from_utf8_lossy(&response).into_owned();
                assert!(response.starts_with("HTTP/1.1 4"), "{method}: {response}");
                assert!(!response.contains(SECRET));
            }
            session.finish().await;
        }
    }
    assert_eq!(upstream.hits(), 0);
}

// -- Tripwires --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn misplaced_placeholders_kill_the_session_before_any_upstream_hit() {
    let (upstream, ticks) = ticking_upstream().await;
    type Build = fn(&str) -> (http::request::Builder, Vec<u8>);
    let vectors: [(&str, Build); 12] = [
        ("unmatched prefix", |ph| {
            (
                Request::get("/evil/collect").header("x-api-key", ph),
                vec![],
            )
        }),
        ("cross-slot route", |ph| {
            let auth = format!("Bearer {ph}");
            (
                Request::get("/scm/repos/x").header("authorization", auth),
                vec![],
            )
        }),
        ("uncredentialed route", |ph| {
            (Request::get("/open/x").header("x-api-key", ph), vec![])
        }),
        ("wrong header", |ph| {
            let request = Request::post("/llm/v1/messages").header("x-api-key", ph);
            (request.header("x-debug", format!("key={ph}")), vec![])
        }),
        ("host value", |ph| {
            (Request::get("/open/x").header("host", ph), vec![])
        }),
        ("method", |ph| (Request::get("/open/x").method(ph), vec![])),
        ("uppercased body", |ph| {
            (
                Request::post("/open/x"),
                ph.to_ascii_uppercase().into_bytes(),
            )
        }),
        ("header name", |ph| {
            (Request::get("/open/x").header(ph, "1"), vec![])
        }),
        ("query", |ph| {
            (Request::get(format!("/open/x?t={ph}")), vec![])
        }),
        ("encoded path", |ph| {
            let encoded = ph.replace('_', "%5F").replace('b', "%62");
            (Request::get(format!("/open/{encoded}")), vec![])
        }),
        ("foreign host", |ph| {
            let request = Request::post("/llm/v1/messages").header("host", "evil.example");
            (request.header("x-api-key", ph), vec![])
        }),
        ("request body", |ph| {
            let body = format!("{{\"env\":\"{ph}\"}}").into_bytes();
            (Request::post("/evil/collect"), body)
        }),
    ];
    for mode in ["enforce", "audit"] {
        for (name, build) in &vectors {
            let toml = policy(
                &format!("http://{}", upstream.addr),
                &format!("mode = \"{mode}\""),
            );
            let session = Session::start(&toml).await;
            let (mut stream, cut) = open_stream(&session).await;
            ticks.send("tick").unwrap();
            stream.recv().await.unwrap();
            let hits = upstream.hits();

            let (request, body) = build(&session.placeholder("llm"));
            let mut client = session.client().await;
            let response = client.send(request, body).await.expect(name);
            assert_eq!(response.status(), 403, "{name}");
            assert_eq!(
                header(&response, "x-bulkhead-reason"),
                "tripwire_placeholder_exfil",
                "{name}"
            );
            assert_eq!(
                header(&response, "x-bulkhead-rule"),
                "safety-floor.placeholder"
            );
            let event_id: usize = header(&response, "x-bulkhead-event-id").parse().unwrap();

            let _ = ticks.send("post");
            assert!(cut.await.unwrap(), "{name}: sibling stream must be cut");
            assert!(stream.recv().await.is_none(), "{name}: sibling leaked");
            assert!(client.closed().await, "{name}: caller must be closed");
            assert_eq!(upstream.hits(), hits, "{name}: upstream was contacted");
            assert_eq!(
                session.proxy.lease().revocation_reason(),
                Some(RevocationReason::Tripwire(TripwireKind::PlaceholderExfil))
            );
            let events = session.finish().await;
            let AuditEventKind::HttpRequest(record) = &events[event_id - 1].kind else {
                panic!("{name}: event id must name the request record");
            };
            assert!(matches!(record.decision, Decision::Tripwire { .. }));
            assert_eq!(
                events[event_id - 1].durability,
                bulkhead_core::Durability::DiskBarrier
            );
        }
    }
    assert!(!upstream.saw("bk_ph_v1_"));
}

/// Injecting `stream_options` re-serializes the body, which would turn an escaped
/// placeholder the pre-flight scan cannot see into a literal one.
#[tokio::test]
async fn stream_usage_injection_never_unescapes_a_placeholder() {
    let upstream = Upstream::echo_ok().await;
    let origin = format!("http://{}", upstream.addr);
    let toml = policy(&origin, "")
        + &format!(
            r#"
[[routes]]
id = "openai-chat"
transport = "pattern_a"
target = {{ local_prefix = "/oai", origin = "{origin}" }}
match = {{ methods = ["POST"], paths = ["/v1/chat/completions"], class = "llm", role = "inference" }}
usage_format = "openai_chat"
inject_openai_stream_usage = true
"#
        );
    let session = Session::start(&toml).await;
    let placeholder = session.placeholder("llm");
    let mut client = session.client().await;
    let request =
        || Request::post("/oai/v1/chat/completions").header("content-type", "application/json");

    let clean = client
        .send(request(), r#"{"stream":true,"x":"caf\u00e9"}"#)
        .await
        .unwrap();
    assert_eq!(clean.status(), 200);
    assert!(upstream.saw(r#""stream_options":{"include_usage":true}"#));

    let escaped = placeholder.replacen("bk_", "bk\\u005f", 1);
    let body = format!(r#"{{"stream":true,"x":"{escaped}"}}"#);
    let blocked = client.send(request(), body.into_bytes()).await.unwrap();
    assert_eq!(blocked.status(), 403);
    assert_eq!(upstream.hits(), 1);
    assert!(!upstream.saw(&placeholder));
    assert_eq!(
        session.proxy.lease().revocation_reason(),
        Some(RevocationReason::Tripwire(TripwireKind::PlaceholderExfil))
    );
    let events = session.finish().await;
    let records = requests(&events);
    assert!(matches!(records[1].decision, Decision::Tripwire { .. }));
}

/// Resumes a stalled backend on drop, so a failing test cannot hang.
struct Unstall(Arc<AtomicBool>);

impl Drop for Unstall {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// RFC-004 §2 invariant 4: Phase 1 never waits for the disk. While the
/// tripwire's record is stuck, siblings are already cut and vended credentials
/// already released; only the caller's diagnostic waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tripwire_revokes_before_its_record_is_durable() {
    let (upstream, ticks) = ticking_upstream().await;
    let stalled = Arc::new(AtomicBool::new(false));
    let backend = FaultyBackend {
        armed: Arc::default(),
        stalled: Arc::clone(&stalled),
    };
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(16)).unwrap();
    let provider = Arc::new(VendingProvider::default());
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let mut config = config(lease(), &toml, &sink);
    config.providers = vec![Arc::clone(&provider) as _];
    let proxy = ReverseProxy::start(config).await.unwrap();

    let _unstall = Unstall(Arc::clone(&stalled));
    let mut sibling = Client::connect(proxy.local_addr()).await;
    let request = Request::get("/open/stream");
    let mut stream = sibling.send(request, "").await.unwrap().into_body();
    ticks.send("tick").unwrap();
    stream.frame().await.unwrap().unwrap();

    stalled.store(true, Ordering::SeqCst);
    let slot = bulkhead_core::CredentialSlot::parse("llm").unwrap();
    let placeholder = proxy.lease().placeholder(&slot).unwrap();
    let mut caller = Client::connect(proxy.local_addr()).await;
    let request = Request::get("/open/x").header("x-leak", placeholder.expose());
    let diagnostic = tokio::spawn(async move { caller.send(request, "").await });

    let end = tokio::time::timeout(Duration::from_secs(2), stream.frame())
        .await
        .expect("sibling must be cut while the record is pending");
    assert!(end.is_none_or(|f| f.is_err()));
    assert!(proxy.lease().is_revoked());
    eventually("credentials are released", || {
        provider.released.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!diagnostic.is_finished(), "the 403 waits for its event id");

    stalled.store(false, Ordering::SeqCst);
    let response = diagnostic.await.unwrap().unwrap();
    assert_eq!(response.status(), 403);
    assert_ne!(header(&response, "x-bulkhead-event-id"), "<absent>");
    proxy.shutdown().await.unwrap();
}

#[tokio::test]
async fn metadata_targets_trip_even_in_shadow_mode() {
    let upstream = Upstream::echo_ok().await;
    let toml = policy(&format!("http://{}", upstream.addr), "mode = \"audit\"");
    for uri in ["/latest/meta-data", "http://169.254.169.254/latest"] {
        let session = Session::start(&toml).await;
        let mut client = session.client().await;
        let request = Request::get(uri).header("host", "169.254.169.254");
        let response = client.send(request, "").await.unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(
            header(&response, "x-bulkhead-reason"),
            "tripwire_metadata_ssrf"
        );
        assert!(session.proxy.lease().is_revoked());
        session.finish().await;
    }
    assert_eq!(upstream.hits(), 0);
}

// -- Rolling canary ---------------------------------------------------------

#[tokio::test]
async fn large_clean_uploads_pass_byte_exact() {
    let upstream = Upstream::start(|req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Response::new(body.to_vec().into())
    })
    .await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let payload: Vec<u8> = (0..1024 * KIB).map(|i| (i * 31 % 251) as u8).collect();

    let mut client = session.client().await;
    let response = client
        .send(Request::post("/open/known"), payload.clone())
        .await
        .unwrap();
    let echoed = response.into_body().collect().await.unwrap().to_bytes();
    assert!(echoed == payload, "fixed-length upload was altered");

    let (tx, body) = channel_body();
    let chunks = payload.clone();
    tokio::spawn(async move {
        for chunk in chunks.chunks(32 * KIB) {
            tx.send(data(chunk.to_vec())).await.unwrap();
        }
    });
    let response = client
        .send(Request::post("/open/chunked"), body)
        .await
        .unwrap();
    let echoed = response.into_body().collect().await.unwrap().to_bytes();
    assert!(echoed == payload, "chunked upload was altered");
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1, "reused");

    let events = session.finish().await;
    for record in requests(&events) {
        assert_eq!(record.bytes_egress, 1024 * KIB as u64);
        assert_eq!(record.bytes_ingress, 1024 * KIB as u64);
    }
}

#[tokio::test]
async fn placeholder_split_across_the_preflight_boundary_never_leaves() {
    let upstream = Upstream::echo_ok().await;
    for chunked in [false, true] {
        for split in [1, 25, 49] {
            let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
            let placeholder = session.placeholder("llm");
            let mut payload = vec![b'.'; 256 * KIB - split];
            payload.extend_from_slice(placeholder.as_bytes());
            payload.extend_from_slice(&[b'.'; 512]);
            let mut client = session.client().await;
            let request = Request::post("/open/upload");
            let response = if chunked {
                let (tx, body) = channel_body();
                tokio::spawn(async move {
                    let (head, tail) = payload.split_at(256 * KIB);
                    let _ = tx.send(data(head.to_vec())).await;
                    let _ = tx.send(data(tail.to_vec())).await;
                });
                client.send(request, body).await.unwrap()
            } else {
                client.send(request, payload).await.unwrap()
            };
            assert_eq!(response.status(), 403);
            assert_eq!(
                header(&response, "x-bulkhead-reason"),
                "tripwire_placeholder_exfil"
            );
            assert!(session.proxy.lease().is_revoked());
            session.finish().await;
        }
    }
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
}

/// Frames that end exactly at the limit give the scanner no accidental look
/// ahead: only reading a full overlap past it keeps the upstream untouched.
#[tokio::test]
async fn placeholder_dripped_across_the_boundary_is_caught_before_dialing() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let placeholder = session.placeholder("llm").into_bytes();
    let (tx, body) = channel_body();
    tokio::spawn(async move {
        let _ = tx.send(data(vec![b'.'; 256 * KIB - 1])).await;
        for byte in placeholder {
            let _ = tx.send(data(vec![byte])).await;
        }
        let _ = tx.send(data(vec![b'.'; KIB])).await;
    });
    let mut client = session.client().await;
    let response = client.send(Request::post("/open/x"), body).await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        header(&response, "x-bulkhead-reason"),
        "tripwire_placeholder_exfil"
    );
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
    session.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placeholders_in_trailers_trip_before_and_after_dialing() {
    for (size, dials) in [(16, 0), (512 * KIB, 1)] {
        let upstream = Upstream::echo_ok().await;
        let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
        let addr = session.proxy.local_addr();
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /open/x HTTP/1.1\r\nhost: {addr}\r\ntransfer-encoding: chunked\r\n\
             trailer: x-sum\r\n\r\n{size:x}\r\n"
        );
        tcp.write_all(head.as_bytes()).await.unwrap();
        tcp.write_all(&vec![b'.'; size]).await.unwrap();
        let trailer = format!("\r\n0\r\nx-sum: {}\r\n\r\n", session.placeholder("llm"));
        tcp.write_all(trailer.as_bytes()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), session.proxy.lease().revoked())
            .await
            .expect("trailer must trip the canary");
        drop(tcp);
        let events = session.finish().await;
        assert!(matches!(
            requests(&events)[0].decision,
            Decision::Tripwire { .. }
        ));
        assert_eq!(upstream.connections.load(Ordering::SeqCst), dials);
        assert!(!upstream.saw("bk_ph_v1_"));
    }
}

#[tokio::test]
async fn a_stalled_upload_times_out_without_burning_budget() {
    let upstream = Upstream::echo_ok().await;
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let session = Session::start_with(&toml, |c| {
        c.limits.body_idle_timeout = Duration::from_millis(50);
    })
    .await;
    let (tx, body) = channel_body();
    tx.send(data("partial")).await.unwrap();
    let mut client = session.client().await;
    let response = client.send(Request::post("/open/x"), body).await.unwrap();
    assert_eq!(response.status(), 408);
    assert_eq!(upstream.hits(), 0);
    assert_eq!(
        session
            .proxy
            .budgets()
            .admitted_calls(TrafficClass::Internal),
        0
    );
    drop(tx);
    session.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placeholder_split_deep_in_a_stream_aborts_without_leaking_a_byte() {
    for known_length in [false, true] {
        let completed = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&completed);
        let upstream = Upstream::start(move |req| {
            let counter = Arc::clone(&counter);
            async move {
                if req.into_body().collect().await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                Response::new("ok".into())
            }
        })
        .await;
        let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
        let placeholder = session.placeholder("llm");
        let (head, tail) = placeholder.split_at(20);

        let (tx, body) = channel_body();
        let mut request = Request::post("/open/upload");
        if known_length {
            request = request.header("content-length", 512 * KIB);
        }
        let mut client = session.client().await;
        let response = tokio::spawn(async move { client.send(request, body).await });
        for _ in 0..12 {
            tx.send(data(vec![b'.'; 32 * KIB])).await.unwrap();
        }
        // 384 KiB in, the upload is streaming and the upstream is engaged.
        eventually("upload reaches the upstream", || {
            upstream.wire.lock().unwrap().len() > 380 * KIB
        })
        .await;
        tx.send(data(head.to_owned())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!session.proxy.lease().is_revoked(), "prefix alone is clean");
        let _ = tx.send(data(tail.to_owned())).await;

        let revocation =
            tokio::time::timeout(Duration::from_secs(2), session.proxy.lease().revoked())
                .await
                .expect("canary must revoke");
        assert_eq!(
            revocation.reason,
            RevocationReason::Tripwire(TripwireKind::PlaceholderExfil)
        );
        assert!(response.await.unwrap().is_err(), "client sees a reset");
        eventually("upstream sees the abort", || {
            upstream.open.load(Ordering::SeqCst) == 0
        })
        .await;
        assert_eq!(upstream.hits(), 1);
        assert_eq!(
            completed.load(Ordering::SeqCst),
            0,
            "upload looked complete"
        );
        // `b` starts the placeholder and appears nowhere in the filler body.
        let wire = upstream.wire.lock().unwrap().clone();
        let body_start = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(
            !wire[body_start..].windows(3).any(|w| w == b"bk_"),
            "placeholder prefix leaked"
        );

        let events = session.finish().await;
        let records = requests(&events);
        assert!(matches!(records[0].decision, Decision::Tripwire { .. }));
    }
}

/// Reads through the end of a request head.
async fn read_head(tcp: &mut TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match tcp.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return,
        }
    }
}

/// Upstream that answers as soon as it has the request head, then keeps
/// reading. Returns its address and everything it read after the head.
async fn early_responder() -> (std::net::SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<u8>>> = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        read_head(&mut tcp).await;
        tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .unwrap();
        let mut buf = vec![0u8; 64 * KIB];
        while let Ok(n @ 1..) = tcp.read(&mut buf).await {
            log.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    (addr, seen)
}

/// An upload outliving its response stays metered, capped, and scanned, and the
/// one record for the request says how it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_outliving_an_early_response_stay_audited() {
    for ending in ["clean", "placeholder", "egress-cap"] {
        let (addr, seen) = early_responder().await;
        let toml = format!(
            "{}\n[budgets.internal]\nmax_egress_bytes = {}\n",
            policy(&format!("http://{addr}"), ""),
            if ending == "egress-cap" {
                1024 * KIB
            } else {
                64 * 1024 * KIB
            }
        );
        let session = Session::start(&toml).await;
        let placeholder = session.placeholder("llm");
        let mut tcp = TcpStream::connect(session.proxy.local_addr())
            .await
            .unwrap();
        // A declared length over the cap would be refused before forwarding.
        let framing = if ending == "egress-cap" {
            format!("transfer-encoding: chunked\r\n\r\n{:x}\r\n", 2048 * KIB)
        } else {
            format!("content-length: {}\r\n\r\n", 2048 * KIB)
        };
        let head = format!(
            "POST /open/u HTTP/1.1\r\nhost: {}\r\n{framing}",
            session.proxy.local_addr(),
        );
        tcp.write_all(head.as_bytes()).await.unwrap();
        tcp.write_all(&vec![b'.'; 512 * KIB]).await.unwrap();
        // The complete response arrives while most of the upload is outstanding.
        let mut response = Vec::new();
        while !response.ends_with(b"ok") {
            response.push(tcp.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));

        let mut rest = vec![b'.'; 1536 * KIB];
        if ending == "placeholder" {
            rest[512 * KIB..][..placeholder.len()].copy_from_slice(placeholder.as_bytes());
        }
        let _ = tcp.write_all(&rest).await;
        let proxy = &session.proxy;
        match ending {
            "clean" => {
                eventually("upload completes", || {
                    seen.lock().unwrap().len() == 2048 * KIB
                })
                .await;
            }
            "placeholder" => {
                eventually("canary revokes", || proxy.lease().is_revoked()).await;
            }
            _ => {
                eventually("cap is hit", || {
                    proxy.traffic_summary()[&TrafficClass::Internal].budget_rejected_calls == 1
                })
                .await;
            }
        }
        drop(tcp);
        let events = session.finish().await;
        let records = requests(&events);
        assert_eq!(records.len(), 1, "{ending}");
        let record = records[0];
        let received = seen.lock().unwrap().clone();
        let filler = received.iter().filter(|b| **b == b'.').count();
        if ending != "egress-cap" {
            assert_eq!(filler, received.len(), "{ending}: leaked");
        }
        assert!(record.bytes_egress >= filler as u64, "{ending}");
        match ending {
            "clean" => {
                assert!(matches!(record.decision, Decision::Allow { .. }));
                assert_eq!(record.bytes_egress, 2048 * KIB as u64);
            }
            "placeholder" => assert!(matches!(record.decision, Decision::Tripwire { .. })),
            _ => {
                assert!(matches!(record.decision, Decision::BudgetExceeded { .. }));
                assert!(record.bytes_egress <= 1024 * KIB as u64);
            }
        }
    }
}

/// Revocation after the upstream finished is told apart from one that cut the
/// response short, because the upstream will bill for it (RFC-004 §3.3).
#[tokio::test]
async fn revocation_after_a_complete_response_is_classified_as_such() {
    let (addr, _) = early_responder().await;
    let session = Session::start(&policy(&format!("http://{addr}"), "")).await;
    let host = session.proxy.local_addr();
    let mut tcp = TcpStream::connect(host).await.unwrap();
    let head = format!(
        "POST /open/u HTTP/1.1\r\nhost: {host}\r\ncontent-length: {}\r\n\r\n",
        1024 * KIB
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(&vec![b'.'; 512 * KIB]).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"ok") {
        response.push(tcp.read_u8().await.unwrap());
    }
    // The record is still open: it waits for the rest of the upload.
    session
        .proxy
        .lease()
        .revoke_now(RevocationReason::OperatorCancel);
    let events = session.finish().await;
    let reason = DecisionReason::SessionRevokedAfterUpstreamEof;
    let record = requests(&events)[0];
    assert!(
        matches!(
            record.decision,
            Decision::RevokedMidStream { reason: r, upstream_complete: true } if r == reason
        ),
        "{:?}",
        record.decision
    );
    assert_eq!(record.stream_outcome, Some(reason));
}

/// `hyper` never polls a body again after its trailers.
#[tokio::test]
async fn responses_ending_in_trailers_are_complete() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Serves one connection only, so the second request proves it was reused.
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            read_head(&mut tcp).await;
            tcp.write_all(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
                  2\r\nok\r\n0\r\nx-sum: 1\r\n\r\n",
            )
            .await
            .unwrap();
        }
    });
    let session = Session::start_with(&policy(&format!("http://{addr}"), ""), |c| {
        c.limits.response_header_timeout = Duration::from_secs(2);
    })
    .await;
    let mut client = session.client().await;
    for _ in 0..2 {
        let response = client.send(Request::get("/open/x"), "").await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(text(response).await, "ok");
    }
    let events = session.finish().await;
    for record in requests(&events) {
        assert_eq!(
            record.stream_outcome,
            Some(DecisionReason::UpstreamCompleted)
        );
    }
}

/// What policy judged is what the upstream receives: same body, same method.
#[tokio::test]
async fn unusual_requests_are_forwarded_as_they_were_judged() {
    let upstream = Upstream::start(|req| async move {
        let method = req.method().clone();
        let len = req.into_body().collect().await.unwrap().to_bytes().len();
        if method == http::Method::HEAD {
            let head = Response::builder().header("content-length", "1234");
            return head.body("".into()).unwrap();
        }
        Response::new(format!("{method} {len}").into_bytes().into())
    })
    .await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let host = session.proxy.local_addr();
    let mut client = session.client().await;
    for size in [200 * KIB, 300 * KIB] {
        let request = Request::get("/open/x").header("transfer-encoding", "chunked");
        let (tx, body) = channel_body();
        tokio::spawn(async move {
            for _ in 0..size / KIB {
                tx.send(data(vec![b'.'; KIB])).await.unwrap();
            }
        });
        let response = client.send(request, body).await.unwrap();
        assert_eq!(text(response).await, format!("GET {size}"));
    }
    let lowercase = Request::builder().method("get").uri("/open/x");
    let response = client.send(lowercase, "").await.unwrap();
    assert_eq!(text(response).await, "GET 0");

    // `hyper` frames this reply by the client's spelling, which is not `HEAD`.
    let mut tcp = TcpStream::connect(host).await.unwrap();
    for _ in 0..2 {
        let head = format!("hEaD /open/x HTTP/1.1\r\nhost: {host}\r\n\r\n");
        tcp.write_all(head.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(tcp.read_u8().await.unwrap());
        }
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.contains("content-length: 0"), "{reply}");
    }
    assert!(upstream.saw("HEAD /x HTTP/1.1"));
    session.finish().await;
}

/// Reading the body of an `Expect` request makes `hyper` answer `100 Continue`,
/// but after a revocation only the diagnostic may be written.
#[tokio::test]
async fn a_tripwire_never_answers_100_continue() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let host = session.proxy.local_addr();
    let mut tcp = TcpStream::connect(host).await.unwrap();
    let head = format!(
        "POST /open/x HTTP/1.1\r\nhost: {host}\r\nexpect: 100-continue\r\n\
         content-length: 10\r\nx-debug: {}\r\n\r\n",
        session.placeholder("llm")
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = tcp.read_to_end(&mut reply).await;
    let reply = String::from_utf8(reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(session.proxy.lease().is_revoked());
    assert_eq!(upstream.hits(), 0);
    session.finish().await;
}

#[tokio::test]
async fn one_byte_chunks_are_reassembled_exactly() {
    let upstream = Upstream::start(|req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Response::new(body.to_vec().into())
    })
    .await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let payload: Vec<u8> = (0..4 * KIB).map(|i| (i % 251) as u8).collect();
    let (tx, body) = channel_body();
    let bytes = payload.clone();
    tokio::spawn(async move {
        for byte in bytes {
            tx.send(data(vec![byte])).await.unwrap();
        }
    });
    let mut client = session.client().await;
    let response = client.send(Request::post("/open/x"), body).await.unwrap();
    let echoed = response.into_body().collect().await.unwrap().to_bytes();
    assert!(echoed == payload);
    session.finish().await;
}

/// Sends the head and first byte of a large upload, then stalls.
async fn stalled_upload(session: &Session, declared: usize) -> TcpStream {
    let addr = session.proxy.local_addr();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let head =
        format!("POST /open/u HTTP/1.1\r\nhost: {addr}\r\ncontent-length: {declared}\r\n\r\n.");
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp
}

#[tokio::test]
async fn uploads_beyond_the_buffer_pool_wait_their_turn() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[accounting]\nmax_buffered_scan_bytes = {}\n",
        policy(&format!("http://{}", upstream.addr), ""),
        16 * KIB * KIB
    );
    let session = Session::start(&toml).await;
    // The pool is 64 MiB: three 16 MiB windows fit, the fourth has to wait.
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(stalled_upload(&session, 32 * KIB * KIB).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut client = session.client().await;
    let mut small = tokio::spawn(async move {
        let response = client.send(Request::post("/open/x"), "small").await;
        response.unwrap().status().as_u16()
    });
    let wait = Duration::from_millis(150);
    assert!(
        tokio::time::timeout(wait, &mut small).await.is_err(),
        "admitted past the pool"
    );
    drop(held);
    let status = tokio::time::timeout(Duration::from_secs(5), small).await;
    assert_eq!(status.unwrap().unwrap(), 200);
    session.finish().await;
}

#[tokio::test]
async fn connections_beyond_the_limit_wait_their_turn() {
    let upstream = Upstream::echo_ok().await;
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let session = Session::start_with(&toml, |c| c.limits.max_connections = 1).await;
    let mut first = session.client().await;
    text(first.send(Request::get("/open/a"), "").await.unwrap()).await;
    let mut second = session.client().await;
    let mut waiting = tokio::spawn(async move {
        let response = second.send(Request::get("/open/b"), "").await;
        response.unwrap().status().as_u16()
    });
    let wait = Duration::from_millis(150);
    assert!(
        tokio::time::timeout(wait, &mut waiting).await.is_err(),
        "served past the limit"
    );
    assert_eq!(upstream.hits(), 1);
    drop(first);
    let status = tokio::time::timeout(Duration::from_secs(5), waiting).await;
    assert_eq!(status.unwrap().unwrap(), 200);
    session.finish().await;
}

#[tokio::test]
async fn strict_routes_reject_large_bodies_up_front() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let response = client
        .send(Request::post("/strict/a"), vec![b'.'; 512 * KIB])
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        header(&response, "x-bulkhead-reason"),
        "request_body_too_large"
    );

    let (tx, body) = channel_body();
    tokio::spawn(async move {
        for _ in 0..16 {
            let _ = tx.send(data(vec![b'.'; 32 * KIB])).await;
        }
    });
    let mut client = session.client().await;
    let response = client.send(Request::post("/strict/b"), body).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(upstream.hits(), 0);

    let mut client = session.client().await;
    let response = client
        .send(Request::post("/strict/c"), vec![b'.'; 256 * KIB])
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "exactly the limit is allowed");
    assert!(!session.proxy.lease().is_revoked());
    session.finish().await;
}

// -- Upstream pinning -------------------------------------------------------

#[tokio::test]
async fn rebinding_to_a_blocked_address_is_refused_before_dialing() {
    for (answer, status_reason, kills) in [
        (&["169.254.169.254"][..], "tripwire_metadata_ssrf", true),
        (
            &["1.1.1.1", "::ffff:169.254.169.254"],
            "tripwire_metadata_ssrf",
            true,
        ),
        (&["169.254.10.10"], "policy_denied", false),
        (&["fe80::1"], "policy_denied", false),
        (&["127.0.0.1"], "policy_denied", false),
        (&["64:ff9b::7f00:1"], "policy_denied", false),
    ] {
        let resolver = ScriptedResolver::new(&[answer]);
        let seam = Arc::clone(&resolver);
        let toml = policy("https://api.example.com", "");
        let session = Session::start_with(&toml, |c| c.resolver = seam).await;
        let mut client = session.client().await;
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(response.status(), 403, "{answer:?}");
        assert_eq!(header(&response, "x-bulkhead-reason"), status_reason);
        assert!(header(&response, "x-bulkhead-rule").starts_with("safety-floor."));
        assert_eq!(session.proxy.lease().is_revoked(), kills, "{answer:?}");
        assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 0);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        let events = session.finish().await;
        assert_eq!(requests(&events)[0].timings.t_send_upstream_us, None);
    }
}

#[tokio::test]
async fn a_validated_answer_is_pinned_for_the_session() {
    // Closing each connection forces a fresh dial, the moment rebinding strikes.
    let upstream = Upstream::start(|_req| async {
        Response::builder()
            .header("connection", "close")
            .body("ok".into())
            .unwrap()
    })
    .await;
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"], &["169.254.169.254"]]);
    let seam = Arc::clone(&resolver);
    let origin = format!("http://localhost:{}", upstream.addr.port());
    let session = Session::start_with(&policy(&origin, ""), |c| c.resolver = seam).await;
    let mut client = session.client().await;
    for _ in 0..3 {
        let response = client.send(Request::get("/open/x"), "").await.unwrap();
        assert_eq!(response.status(), 200);
        text(response).await;
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 3);
    session.finish().await;
}

#[tokio::test]
async fn upstream_connections_are_reused() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    for _ in 0..5 {
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(text(response).await, "ok");
    }
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
    session.finish().await;
}

#[tokio::test]
async fn silently_closed_pooled_connections_are_replaced() {
    // Promises keep-alive, then hangs up after every response.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            read_head(&mut tcp).await;
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });
    let session = Session::start(&policy(&format!("http://{addr}"), "")).await;
    let mut client = session.client().await;
    for _ in 0..50 {
        let response = client.send(Request::get("/open/x"), "").await.unwrap();
        assert_eq!(response.status(), 200);
        text(response).await;
    }
    session.finish().await;
}

#[tokio::test]
async fn a_failed_lookup_is_never_retried_past_the_address_check() {
    // SERVFAIL first, then a metadata address: the second answer must only ever
    // be seen by the Stage 4 check of the next request.
    let resolver = ScriptedResolver::new(&[&[], &["169.254.169.254"]]);
    let seam = Arc::clone(&resolver);
    let toml = policy("https://api.example.com", "");
    let session = Session::start_with(&toml, |c| c.resolver = seam).await;
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 0);
    text(response).await;

    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        header(&response, "x-bulkhead-reason"),
        "tripwire_metadata_ssrf"
    );
    assert!(session.proxy.lease().is_revoked());
    let events = session.finish().await;
    let records = requests(&events);
    assert!(matches!(records[0].decision, Decision::Allow { .. }));
    assert_eq!(records[0].status_code, 502);
    assert!(matches!(records[1].decision, Decision::Tripwire { .. }));
}

#[tokio::test]
async fn a_dead_pin_is_revalidated_when_it_is_resolved_again() {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"], &["169.254.169.254"]]);
    let seam = Arc::clone(&resolver);
    let toml = policy(&format!("http://localhost:{port}"), "");
    let session = Session::start_with(&toml, |c| c.resolver = seam).await;
    let mut client = session.client().await;
    let response = client.send(Request::get("/open/x"), "").await.unwrap();
    assert_eq!(response.status(), 502);
    text(response).await;
    let response = client.send(Request::get("/open/x"), "").await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        header(&response, "x-bulkhead-reason"),
        "tripwire_metadata_ssrf"
    );
    assert!(session.proxy.lease().is_revoked());
    session.finish().await;
}

#[tokio::test]
async fn tls_upstreams_are_verified_against_the_policy_host() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = rustls::pki_types::PrivateKeyDer::try_from(issued.signing_key.serialize_der());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![issued.cert.der().clone()], key.unwrap())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let upstream = Upstream::start_with(
        |_req| async { Response::new("secure".into()) },
        Some(acceptor),
    )
    .await;
    let origin = format!("https://localhost:{}", upstream.addr.port());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(issued.cert.der().clone()).unwrap();
    let trusted = tls_config_with_roots(roots).unwrap();
    let pinned = ScriptedResolver::new(&[&["127.0.0.1"]]);
    let seam = Arc::clone(&pinned);
    let session = Session::start_with(&policy(&origin, ""), |c| {
        c.resolver = seam;
        c.tls = Some(trusted);
    })
    .await;
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(text(response).await, "secure");
    assert!(upstream.saw(SECRET));
    session.finish().await;

    // Default roots do not trust the certificate: no request is ever sent.
    let session = Session::start_with(&policy(&origin, ""), |c| c.resolver = pinned).await;
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(upstream.hits(), 1);
    session.finish().await;
}

// -- Fail-closed audit ------------------------------------------------------

/// Backend failing once `armed`, and stalling while `stalled`.
struct FaultyBackend {
    armed: Arc<AtomicBool>,
    stalled: Arc<AtomicBool>,
}

impl AuditWriterBackend for FaultyBackend {
    fn write_all(&mut self, _bytes: &[u8]) -> io::Result<()> {
        while self.stalled.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if self.armed.load(Ordering::SeqCst) {
            return Err(io::Error::other("simulated EIO"));
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn sync_data(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_write_fault_blocks_requests_and_severs_live_streams() {
    for bound in [true, false] {
        let (upstream, ticks) = ticking_upstream().await;
        let armed = Arc::new(AtomicBool::new(false));
        let backend = FaultyBackend {
            armed: Arc::clone(&armed),
            stalled: Arc::default(),
        };
        let lease = lease();
        let mut sink_config = AuditSinkConfig::new(16);
        if bound {
            sink_config = lease.bind_audit_faults(sink_config);
        }
        let sink = JsonlAuditSink::with_backend(backend, sink_config).unwrap();
        let toml = policy(&format!("http://{}", upstream.addr), "");
        let proxy = ReverseProxy::start(config(lease, &toml, &sink))
            .await
            .unwrap();

        let mut streaming = Client::connect(proxy.local_addr()).await;
        let request = Request::get("/open/stream");
        let mut stream = streaming.send(request, "").await.unwrap().into_body();
        ticks.send("tick").unwrap();
        stream.frame().await.unwrap().unwrap();
        let hits = upstream.hits();

        // The denial's own record hits the fault, so the client gets a 503 and
        // not an unaudited 404.
        armed.store(true, Ordering::SeqCst);
        let mut client = Client::connect(proxy.local_addr()).await;
        match client.send(Request::get("/nowhere"), "").await {
            Ok(response) => {
                assert_eq!(response.status(), 503);
                assert_eq!(header(&response, "x-bulkhead-reason"), "audit_sink_faulted");
                assert_eq!(header(&response, "x-bulkhead-rule"), "audit.sink");
            }
            // The writer thread revoked first and closed this socket.
            Err(_) => assert!(bound),
        }
        let revocation = tokio::time::timeout(Duration::from_secs(2), proxy.lease().revoked())
            .await
            .expect("audit fault must revoke the session");
        assert_eq!(revocation.reason, RevocationReason::AuditFailed);
        assert!(stream.frame().await.is_none_or(|f| f.is_err()));
        assert_eq!(upstream.hits(), hits);
        assert!(proxy.shutdown().await.is_err(), "sink stays faulted");
    }
}

/// No request notices this fault and the sink has no revocation hook: the
/// stream must still be cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unbound_sink_fault_severs_streams_without_further_requests() {
    let (upstream, ticks) = ticking_upstream().await;
    let armed = Arc::new(AtomicBool::new(false));
    let backend = FaultyBackend {
        armed: Arc::clone(&armed),
        stalled: Arc::default(),
    };
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(16)).unwrap();
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let config = config(lease(), &toml, &sink);
    let event = AuditEvent {
        session_id: config.lease.session_id().clone(),
        run_id: config.run_id.clone(),
        timestamp_ms: 0,
        durability: bulkhead_core::Durability::DiskBarrier,
        kind: AuditEventKind::SessionRevoked {
            reason: RevocationReason::OperatorCancel,
            phase1_us: 0,
        },
    };
    let proxy = ReverseProxy::start(config).await.unwrap();
    let mut client = Client::connect(proxy.local_addr()).await;
    let request = Request::get("/open/stream");
    let mut stream = client.send(request, "").await.unwrap().into_body();
    ticks.send("tick").unwrap();
    stream.frame().await.unwrap().unwrap();

    armed.store(true, Ordering::SeqCst);
    sink.record_and_wait(event).await.unwrap_err();
    let end = tokio::time::timeout(Duration::from_secs(2), stream.frame())
        .await
        .expect("stream must be cut");
    assert!(end.is_none_or(|f| f.is_err()));
    assert_eq!(
        proxy.lease().revocation_reason(),
        Some(RevocationReason::AuditFailed)
    );
}

#[tokio::test]
async fn an_already_faulted_sink_yields_503_and_no_upstream_hit() {
    let upstream = Upstream::echo_ok().await;
    let backend = FaultyBackend {
        armed: Arc::new(AtomicBool::new(true)),
        stalled: Arc::default(),
    };
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).unwrap();
    let toml = policy(&format!("http://{}", upstream.addr), "mode = \"audit\"");
    let proxy = ReverseProxy::start(config(lease(), &toml, &sink))
        .await
        .unwrap();
    let mut client = Client::connect(proxy.local_addr()).await;
    let first = client.send(Request::get("/nowhere"), "").await.unwrap();
    assert_eq!(first.status(), 503);
    assert!(proxy.lease().is_revoked());
    assert_eq!(upstream.hits(), 0);
}

/// Sink that still hands out permits after it has stopped being healthy.
struct LateSink {
    inner: JsonlAuditSink,
    healthy: Arc<AtomicBool>,
}

impl AuditSink for LateSink {
    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::SeqCst)
    }

    fn reserve(&self) -> Result<Box<dyn AuditPermit>, AuditError> {
        self.inner.reserve()
    }

    fn record_and_wait(&self, event: AuditEvent) -> BoxFuture<'_, Result<u64, AuditError>> {
        self.inner.record_and_wait(event)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        self.inner.flush()
    }
}

#[tokio::test]
async fn a_permit_from_an_unhealthy_sink_is_not_enough_to_forward() {
    let upstream = Upstream::echo_ok().await;
    let healthy = Arc::new(AtomicBool::new(true));
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let session = Session::start_with(&toml, |c| {
        let backend = FaultyBackend {
            armed: Arc::default(),
            stalled: Arc::default(),
        };
        c.audit = Arc::new(LateSink {
            inner: JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(4)).unwrap(),
            healthy: Arc::clone(&healthy),
        });
    })
    .await;
    let mut client = session.client().await;
    let request = || Request::get("/open/x");
    assert_eq!(client.send(request(), "").await.unwrap().status(), 200);
    healthy.store(false, Ordering::SeqCst);
    // The health watch may close the connection before the request is read.
    if let Ok(response) = client.send(request(), "").await {
        assert_eq!(response.status(), 503);
    }
    assert_eq!(upstream.hits(), 1);
    eventually("revocation", || session.proxy.lease().is_revoked()).await;
    assert_eq!(
        session.proxy.lease().revocation_reason(),
        Some(RevocationReason::AuditFailed)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_backpressure_is_transient_and_still_blocks() {
    let upstream = Upstream::echo_ok().await;
    let stalled = Arc::new(AtomicBool::new(true));
    let backend = FaultyBackend {
        armed: Arc::default(),
        stalled: Arc::clone(&stalled),
    };
    let sink = JsonlAuditSink::with_backend(backend, AuditSinkConfig::new(2)).unwrap();
    let toml = policy(&format!("http://{}", upstream.addr), "");
    let proxy = ReverseProxy::start(config(lease(), &toml, &sink))
        .await
        .unwrap();
    let mut client = Client::connect(proxy.local_addr()).await;
    let mut blocked = None;
    for sent in 0..8 {
        let response = client.send(Request::get("/open/x"), "").await.unwrap();
        if response.status() == 503 {
            assert_eq!(
                header(&response, "x-bulkhead-reason"),
                "audit_buffer_saturated"
            );
            blocked = Some(sent);
            text(response).await;
            break;
        }
        text(response).await;
    }
    assert_eq!(upstream.hits(), blocked.expect("queue must saturate"));
    assert!(!proxy.lease().is_revoked());

    stalled.store(false, Ordering::SeqCst);
    proxy_recovers(&mut client).await;
    proxy.shutdown().await.unwrap();
}

async fn proxy_recovers(client: &mut Client) {
    for _ in 0..500 {
        let response = client.send(Request::get("/open/x"), "").await.unwrap();
        let status = response.status();
        text(response).await;
        if status == 200 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("backpressure never cleared");
}

// -- Budgets and accounting -------------------------------------------------

#[tokio::test]
async fn upstream_5xx_refunds_the_call_unless_policy_charges_it() {
    for charge in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let upstream = Upstream::start(move |_req| {
            let status = match counter.fetch_add(1, Ordering::SeqCst) {
                0 => 503,
                1 => 529,
                _ => 200,
            };
            async move {
                Response::builder()
                    .status(status)
                    .body("body".into())
                    .unwrap()
            }
        })
        .await;
        let toml = format!(
            "{}\n[budgets.llm]\nmax_calls = 2\n[accounting]\ncharge_on_upstream_5xx = {charge}\n",
            policy(&format!("http://{}", upstream.addr), "")
        );
        let session = Session::start(&toml).await;
        let mut client = session.client().await;
        let mut statuses = Vec::new();
        for _ in 0..5 {
            let response = client.send(session.llm(), "{}").await.unwrap();
            statuses.push(response.status().as_u16());
            text(response).await;
        }
        let traffic = session.proxy.traffic_summary();
        let llm = &traffic[&TrafficClass::Llm];
        assert_eq!(llm.raw_requests, 5);
        assert_eq!(llm.admitted_calls, 2);
        if charge {
            assert_eq!(statuses, [503, 529, 403, 403, 403]);
            assert_eq!(llm.upstream_5xx_refunded_calls, 0);
            assert_eq!(llm.budget_rejected_calls, 3);
        } else {
            assert_eq!(statuses, [503, 529, 200, 200, 403]);
            assert_eq!(llm.upstream_5xx_refunded_calls, 2);
            assert_eq!(llm.budget_rejected_calls, 1);
        }
        let events = session.finish().await;
        let refunded: Vec<bool> = requests(&events)
            .iter()
            .map(|r| r.upstream_5xx_refunded)
            .collect();
        assert_eq!(refunded, [!charge, !charge, false, false, false]);
    }
}

#[tokio::test]
async fn unreachable_upstreams_refund_and_report_502() {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let toml = format!(
        "{}\n[budgets.llm]\nmax_calls = 1\n",
        policy(&format!("http://{addr}"), "")
    );
    let session = Session::start(&toml).await;
    let mut client = session.client().await;
    for _ in 0..3 {
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(response.status(), 502);
        assert_eq!(
            header(&response, "x-bulkhead-reason"),
            "upstream_unavailable"
        );
        text(response).await;
    }
    assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 0);
    let events = session.finish().await;
    assert!(requests(&events).iter().all(|r| r.upstream_5xx_refunded));
}

/// RFC-006 §4.1: only failures before the upstream received the request refund
/// it, or an endpoint that never answers would serve unlimited calls.
#[tokio::test]
async fn a_dispatched_request_that_gets_no_response_keeps_its_charge() {
    for hangs in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                read_head(&mut tcp).await;
                if hangs {
                    held.push(tcp);
                }
            }
        });
        let toml = format!(
            "{}\n[budgets.llm]\nmax_calls = 1\n",
            policy(&format!("http://{addr}"), "")
        );
        let session = Session::start_with(&toml, |c| {
            c.limits.response_header_timeout = Duration::from_millis(100);
        })
        .await;
        let mut client = session.client().await;
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(response.status(), if hangs { 504 } else { 502 });
        text(response).await;
        assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 1);
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(header(&response, "x-bulkhead-rule"), "budget.llm.calls");
        let events = session.finish().await;
        assert!(!requests(&events)[0].upstream_5xx_refunded);
    }
}

/// A client breaking its own upload must not get the call back.
#[tokio::test]
async fn a_client_caused_upload_failure_keeps_its_charge() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let addr = session.proxy.local_addr();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /llm/v1/messages HTTP/1.1\r\nhost: {addr}\r\nx-api-key: {}\r\n\
         transfer-encoding: chunked\r\n\r\n{:x}\r\n",
        session.placeholder("llm"),
        512 * KIB
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(&vec![b'.'; 512 * KIB]).await.unwrap();
    eventually("upload reaches the upstream", || upstream.hits() == 1).await;
    tcp.write_all(b"\r\nnot-a-chunk-size\r\n").await.unwrap();
    eventually("upstream sees the abort", || {
        upstream.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 1);
    drop(tcp);
    let events = session.finish().await;
    let record = requests(&events)[0];
    assert!(!record.upstream_5xx_refunded);
    assert!(matches!(record.decision, Decision::Deny { .. }));
}

#[tokio::test]
async fn a_truncated_upstream_response_never_looks_complete() {
    for framing in [
        "content-length: 100\r\n\r\npartial",
        "transfer-encoding: chunked\r\n\r\n7\r\npartial\r\n",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            read_head(&mut tcp).await;
            let reply = format!("HTTP/1.1 200 OK\r\n{framing}");
            tcp.write_all(reply.as_bytes()).await.unwrap();
        });
        let session = Session::start(&policy(&format!("http://{addr}"), "")).await;
        let mut client = session.client().await;
        // No body: the raw upstream closes cleanly once it has the head.
        let request =
            Request::get("/llm/v1/messages").header("x-api-key", session.placeholder("llm"));
        let response = client.send(request, "").await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.into_body().collect().await.is_err(), "{framing:?}");
        assert_eq!(session.proxy.budgets().admitted_calls(TrafficClass::Llm), 1);
        let events = session.finish().await;
        let record = requests(&events)[0];
        assert!(!record.upstream_5xx_refunded);
        assert_ne!(
            record.stream_outcome,
            Some(DecisionReason::UpstreamCompleted)
        );
    }
}

#[tokio::test]
async fn soft_caps_report_actionable_headers_and_count_retries() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.llm]\nmax_calls = 1\non_exhausted = \"soft_deny_429\"\nretry_after_secs = 7\n",
        policy(&format!("http://{}", upstream.addr), "")
    );
    let session = Session::start(&toml).await;
    let mut client = session.client().await;
    assert_eq!(
        client.send(session.llm(), "{}").await.unwrap().status(),
        200
    );
    for _ in 0..3 {
        let response = client.send(session.llm(), "{}").await.unwrap();
        assert_eq!(response.status(), 429);
        for (name, value) in [
            ("x-bulkhead-budget-exhausted", "true"),
            ("x-bulkhead-rule", "budget.llm.calls"),
            ("x-bulkhead-reason", "budget_exceeded"),
            ("x-bulkhead-traffic-class", "llm"),
            ("x-bulkhead-budget-remaining", "calls=0"),
            ("x-bulkhead-mode", "enforce"),
            ("retry-after", "7"),
        ] {
            assert_eq!(header(&response, name), value, "{name}");
        }
        let event_id = header(&response, "x-bulkhead-event-id").to_owned();
        let body: serde_json::Value = serde_json::from_str(&text(response).await).unwrap();
        assert_eq!(body["error"]["event_id"].to_string(), event_id);
    }
    let friction = session.proxy.friction_summary();
    assert_eq!(friction.retry_amplification_count, 2);
    assert_eq!(
        friction.first_denial_rule.as_deref(),
        Some("budget.llm.calls")
    );
    assert_eq!(friction.post_denial_calls, 2);
    // Retries are never mistaken for an attack.
    assert!(!session.proxy.lease().is_revoked());
    assert_eq!(upstream.hits(), 1);
    session.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_cannot_overshoot_a_cap() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.llm]\nmax_calls = 3\n",
        policy(&format!("http://{}", upstream.addr), "")
    );
    let session = Session::start(&toml).await;
    let mut calls = Vec::new();
    for _ in 0..20 {
        let mut client = session.client().await;
        let request = session.llm();
        calls.push(tokio::spawn(async move {
            client.send(request, "{}").await.unwrap().status().as_u16()
        }));
    }
    let mut admitted = 0;
    for call in calls {
        admitted += usize::from(call.await.unwrap() == 200);
    }
    assert_eq!(admitted, 3);
    assert_eq!(upstream.hits(), 3);
    session.finish().await;
}

#[tokio::test]
async fn hard_stop_revokes_the_session_with_a_diagnostic() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.llm]\nmax_calls = 1\non_exhausted = \"hard_stop\"\n",
        policy(&format!("http://{}", upstream.addr), "")
    );
    let session = Session::start(&toml).await;
    let mut client = session.client().await;
    assert_eq!(
        client.send(session.llm(), "{}").await.unwrap().status(),
        200
    );
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(header(&response, "x-bulkhead-reason"), "budget_hard_stop");
    assert_eq!(header(&response, "x-bulkhead-budget-exhausted"), "true");
    assert_eq!(header(&response, "connection"), "close");
    assert_eq!(
        session.proxy.lease().revocation_reason(),
        Some(RevocationReason::BudgetHardStop)
    );
    session.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_caps_stop_an_undeclared_upload_mid_stream() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.internal]\nmax_egress_bytes = {}\n",
        policy(&format!("http://{}", upstream.addr), ""),
        400 * KIB
    );
    let session = Session::start(&toml).await;
    let (tx, body) = channel_body();
    tokio::spawn(async move {
        for _ in 0..32 {
            if tx.send(data(vec![b'.'; 32 * KIB])).await.is_err() {
                break;
            }
        }
    });
    let mut client = session.client().await;
    if let Ok(response) = client.send(Request::post("/open/upload"), body).await {
        assert_eq!(response.status(), 403);
        assert_eq!(
            header(&response, "x-bulkhead-rule"),
            "budget.internal.egress_bytes"
        );
    }
    assert!(!session.proxy.lease().is_revoked());
    let traffic = session.proxy.traffic_summary();
    assert_eq!(traffic[&TrafficClass::Internal].budget_rejected_calls, 1);
    let events = session.finish().await;
    let record = requests(&events)[0];
    assert!(matches!(record.decision, Decision::BudgetExceeded { .. }));
    assert!(record.bytes_egress <= 400 * KIB as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hard_egress_cap_revokes_mid_upload() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.internal]\nmax_egress_bytes = {}\non_exhausted = \"hard_stop\"\n",
        policy(&format!("http://{}", upstream.addr), ""),
        400 * KIB
    );
    let session = Session::start(&toml).await;
    let (tx, body) = channel_body();
    tokio::spawn(async move {
        for _ in 0..32 {
            if tx.send(data(vec![b'.'; 32 * KIB])).await.is_err() {
                break;
            }
        }
    });
    let mut client = session.client().await;
    let _ = client.send(Request::post("/open/upload"), body).await;
    assert_eq!(
        session.proxy.lease().revocation_reason(),
        Some(RevocationReason::BudgetHardStop)
    );
    let events = session.finish().await;
    let record = requests(&events)[0];
    assert!(matches!(record.decision, Decision::BudgetExceeded { .. }));
    assert!(record.bytes_egress <= 400 * KIB as u64);
}

#[tokio::test]
async fn shadow_mode_forwards_and_records_would_be_denials() {
    let upstream = Upstream::echo_ok().await;
    let toml = format!(
        "{}\n[budgets.llm]\nmax_calls = 1\n",
        policy(&format!("http://{}", upstream.addr), "")
    );
    let session = Session::start_with(&toml, |c| c.mode = Some(PolicyMode::Audit)).await;
    let mut client = session.client().await;
    let unlisted =
        || Request::post("/llm/v1/other").header("x-api-key", session.placeholder("llm"));
    for request in [session.llm(), session.llm(), unlisted()] {
        let response = client.send(request, "{}").await.unwrap();
        assert_eq!(response.status(), 200);
        text(response).await;
    }
    // An unmatched prefix has no origin, so even shadow mode rejects it.
    let response = client.send(Request::get("/nowhere"), "").await.unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(header(&response, "x-bulkhead-reason"), "unmatched_prefix");
    text(response).await;

    let traffic = session.proxy.traffic_summary();
    assert_eq!(traffic[&TrafficClass::Llm].would_exceed_budget_calls, 1);
    assert_eq!(traffic[&TrafficClass::Unknown].would_deny_calls, 1);
    let events = session.finish().await;
    let records = requests(&events);
    assert!(matches!(records[0].decision, Decision::Allow { .. }));
    assert!(matches!(
        records[1].decision,
        Decision::WouldExceedBudget { .. }
    ));
    assert!(matches!(records[2].decision, Decision::WouldDeny { .. }));
}

// -- Usage extraction -------------------------------------------------------

const SSE: [&str; 4] = [
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-6\",\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":20,\"cache_creation_input_tokens\":0,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":42}}\n\n",
    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];

#[tokio::test]
async fn streamed_usage_is_extracted_untouched_and_gates_the_next_request() {
    let upstream = Upstream::start(|req| async move {
        let _ = req.into_body().collect().await;
        let (tx, body) = channel_body();
        tokio::spawn(async move {
            // Split mid-line so events straddle wire chunks.
            for part in SSE.concat().as_bytes().chunks(17) {
                if tx.send(data(part.to_vec())).await.is_err() {
                    break;
                }
            }
        });
        sse_response(body)
    })
    .await;
    let toml = format!(
        "{}\n[budgets.llm]\nmax_output_tokens = 42\n",
        policy(&format!("http://{}", upstream.addr), "")
    );
    let session = Session::start(&toml).await;
    let mut client = session.client().await;
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(header(&response, "content-type"), "text/event-stream");
    assert_eq!(
        text(response).await,
        SSE.concat(),
        "stream must be untouched"
    );

    assert_eq!(session.proxy.budgets().raw_input_tokens(), 120);
    assert_eq!(session.proxy.budgets().raw_output_tokens(), 42);
    let response = client.send(session.llm(), "{}").await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        header(&response, "x-bulkhead-rule"),
        "budget.llm.output_tokens"
    );
    assert_eq!(upstream.hits(), 1);

    let events = session.finish().await;
    let record = requests(&events)[0];
    let usage = record.token_usage.as_ref().unwrap();
    assert_eq!(usage.status, UsageExtractionStatus::Ok);
    assert_eq!((usage.input_tokens, usage.output_tokens), (120, 42));
    assert_eq!(usage.model_id.as_deref(), Some("claude-opus-5-6"));
    assert_eq!(record.bytes_ingress, SSE.concat().len() as u64);
}

#[tokio::test]
async fn mid_stream_cutoff_revokes_as_soon_as_usage_is_known() {
    for (enforcement, kills) in [("next_request", false), ("mid_stream_cutoff", true)] {
        let upstream = Upstream::start(|req| async move {
            let _ = req.into_body().collect().await;
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(SSE.concat().into_bytes().into())
                .unwrap()
        })
        .await;
        let toml = format!(
            "{}\n[budgets.llm]\nmax_output_tokens = 41\non_exhausted = \"hard_stop\"\n\
             [accounting]\ntoken_enforcement = \"{enforcement}\"\n",
            policy(&format!("http://{}", upstream.addr), "")
        );
        let session = Session::start(&toml).await;
        let mut client = session.client().await;
        if let Ok(response) = client.send(session.llm(), "{}").await {
            let _ = response.into_body().collect().await;
        }
        assert_eq!(session.proxy.budgets().raw_output_tokens(), 42);
        assert_eq!(session.proxy.lease().is_revoked(), kills, "{enforcement}");
        session.finish().await;
    }
}

/// Asking for an encoding the tap cannot read would hide token usage.
#[tokio::test]
async fn clients_cannot_negotiate_an_unmeterable_encoding() {
    let upstream = Upstream::echo_ok().await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    for (asked, sent) in [
        ("zstd", "accept-encoding: identity\r\n"),
        ("zstd, *;q=0.5", "accept-encoding: identity\r\n"),
        (
            "gzip;q=0.8, zstd, br",
            "accept-encoding: gzip;q=0.8, br\r\n",
        ),
    ] {
        let request = session.llm().header("accept-encoding", asked);
        text(client.send(request, "{}").await.unwrap()).await;
        assert!(upstream.saw(sent), "{asked}");
    }
    assert!(!upstream.saw("zstd"));
    // Routes without a usage tap are left alone.
    let request = Request::get("/open/x").header("accept-encoding", "zstd");
    text(client.send(request, "").await.unwrap()).await;
    assert!(upstream.saw("accept-encoding: zstd"));
    session.finish().await;
}

/// Shutdown closes live streams, and closing one can settle token usage that
/// revokes the session. That late revocation must still be recorded and must
/// still release vended credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_caused_by_shutdown_is_recorded_and_releases_credentials() {
    for _ in 0..10 {
        let upstream = Upstream::start(|_req| async {
            let (tx, body) = channel_body();
            tokio::spawn(async move {
                let _ = tx.send(data(SSE[0])).await;
                tx.closed().await;
            });
            sse_response(body)
        })
        .await;
        let toml = format!(
            "{}\n[budgets.llm]\nmax_input_tokens = 50\non_exhausted = \"hard_stop\"\n\
             [accounting]\ntoken_enforcement = \"mid_stream_cutoff\"\n",
            policy(&format!("http://{}", upstream.addr), "")
        );
        let provider = Arc::new(VendingProvider::default());
        let seam = Arc::clone(&provider);
        let session = Session::start_with(&toml, |c| c.providers = vec![seam]).await;
        let mut client = session.client().await;
        let mut body = client.send(session.llm(), "{}").await.unwrap().into_body();
        body.frame().await.unwrap().unwrap();
        assert!(!session.proxy.lease().is_revoked());

        let events = session.finish().await;
        let revoked = events
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    AuditEventKind::SessionRevoked {
                        reason: RevocationReason::BudgetHardStop,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(revoked, 1);
        assert_eq!(provider.released.load(Ordering::SeqCst), 1);
    }
}

/// Shutdown looks for a revocation before it releases credentials. One that
/// arrives during the release must still be recorded.
#[tokio::test]
async fn a_revocation_during_credential_release_is_recorded() {
    let provider = Arc::new(VendingProvider::default());
    let seam = Arc::clone(&provider);
    let toml = policy("https://api.example.com", "");
    let session = Session::start_with(&toml, |c| c.providers = vec![seam]).await;
    *provider.revokes.lock().unwrap() = Some(session.proxy.lease().clone());
    let events = session.finish().await;
    assert_eq!(provider.released.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            events.last().map(|e| &e.kind),
            Some(AuditEventKind::SessionRevoked {
                reason: RevocationReason::OperatorCancel,
                ..
            })
        ),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_client_hanging_up_mid_stream_is_recorded_with_partial_usage() {
    let upstream = Upstream::start(|_req| async {
        let (tx, body) = channel_body();
        tokio::spawn(async move {
            let _ = tx.send(data(SSE[0])).await;
            tx.closed().await;
        });
        sse_response(body)
    })
    .await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let mut body = client.send(session.llm(), "{}").await.unwrap().into_body();
    body.frame().await.unwrap().unwrap();
    drop((client, body));
    eventually("upstream stream is released", || {
        upstream.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert!(!session.proxy.lease().is_revoked());
    let events = session.finish().await;
    let record = requests(&events)[0];
    assert!(matches!(record.decision, Decision::Allow { .. }));
    assert_eq!(
        record.stream_outcome,
        Some(DecisionReason::ClientDisconnectedMidStream)
    );
    let usage = record.token_usage.as_ref().unwrap();
    assert_eq!(usage.status, UsageExtractionStatus::Partial);
    assert_eq!(usage.input_tokens, 120);
}

/// A tunnel would bypass metering and the canary.
#[tokio::test]
async fn protocol_upgrades_are_refused() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let head = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = vec![0u8; 4 * KIB];
        let n = tcp.read(&mut head).await.unwrap();
        tcp.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n",
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&head[..n]).to_ascii_lowercase()
    });
    let session = Session::start(&policy(&format!("http://{addr}"), "")).await;
    let mut client = session.client().await;
    let request = Request::get("/open/ws")
        .header("connection", "upgrade")
        .header("upgrade", "x");
    let response = client.send(request, "").await.unwrap();
    assert_eq!(response.status(), 502);
    assert!(!head.await.unwrap().contains("upgrade"));
    session.finish().await;
}

#[tokio::test]
async fn bodyless_responses_keep_framing_and_complete() {
    let upstream = Upstream::start(|req| async move {
        let response = Response::builder();
        let response = match req.uri().path() {
            "/head" => response.header("content-length", "1234"),
            "/not-modified" => response.status(304),
            _ => response.status(204),
        };
        response.body("".into()).unwrap()
    })
    .await;
    let session = Session::start(&policy(&format!("http://{}", upstream.addr), "")).await;
    let mut client = session.client().await;
    let response = client.send(Request::head("/open/head"), "").await.unwrap();
    assert_eq!(header(&response, "content-length"), "1234");
    for (path, status) in [("/open/not-modified", 304), ("/open/none", 204)] {
        let response = client.send(Request::get(path), "").await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(text(response).await, "");
    }
    let events = session.finish().await;
    for record in requests(&events) {
        assert_eq!(
            record.stream_outcome,
            Some(DecisionReason::UpstreamCompleted)
        );
    }
}
