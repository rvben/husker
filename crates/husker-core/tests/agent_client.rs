use husker_agent_proto::{
    AgentErrorCode, AgentRequest, AgentResponse, ErrorResponse, ExecResponse, GuestInfoResponse,
    GuestPowerAction, ReadFileResponse, ShellExitResponse, WriteFileResponse, base64_decode,
    read_message, write_message,
};
use husker_core::agent_client::{AgentConnection, AgentError, ShellEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Spawn the agent handler on a temporary Unix socket and return the socket path.
async fn spawn_agent() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = husker_agent::handle_connection(stream).await;
            });
        }
    });

    // Give the listener a moment to start
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    (dir, path)
}

/// Open a typed connection to the agent listening on `path`, the way the
/// daemon does once its backend has handed it a stream.
async fn connect(path: &std::path::Path) -> AgentConnection<tokio::net::UnixStream> {
    AgentConnection::new(tokio::net::UnixStream::connect(path).await.unwrap())
}

#[tokio::test]
async fn client_ping() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    conn.ping().await.unwrap();
}

#[tokio::test]
async fn client_exec() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let result = conn
        .exec("echo", &["hello world"], None, &[])
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout.trim(), "hello world");
    assert!(result.stderr.is_empty());
}

#[tokio::test]
async fn client_exec_with_env_and_workdir() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let result = conn
        .exec(
            "sh",
            &["-c", "echo $TEST_VAR && pwd"],
            Some("/tmp"),
            &[("TEST_VAR", "husker_test")],
        )
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);
    let lines: Vec<&str> = result.stdout.trim().lines().collect();
    assert_eq!(lines[0], "husker_test");
    // macOS uses /private/tmp
    assert!(
        lines[1] == "/tmp" || lines[1] == "/private/tmp",
        "unexpected pwd: {}",
        lines[1]
    );
}

#[tokio::test]
async fn client_exec_failure() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let result = conn
        .exec("sh", &["-c", "exit 42"], None, &[])
        .await
        .unwrap();
    assert_eq!(result.exit_code, 42);
}

#[tokio::test]
async fn client_exec_stream_preserves_binary_chunks_and_exit_status() {
    let (_dir, path) = spawn_agent().await;
    let mut conn = connect(&path).await;
    conn.exec_stream_start(
        "sh",
        &["-c", "printf '\\001\\377'; printf err >&2; exit 9"],
        None,
        &[],
        Some(5),
    )
    .await
    .unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = loop {
        match conn.exec_stream_recv().await.unwrap() {
            husker_core::ExecStreamEvent::Stdout(data) => stdout.extend(data),
            husker_core::ExecStreamEvent::Stderr(data) => stderr.extend(data),
            husker_core::ExecStreamEvent::Exit(code) => break code,
            husker_core::ExecStreamEvent::StdinReady => panic!("stdin was not attached"),
        }
    };
    assert_eq!(stdout, [1, 0xff]);
    assert_eq!(stderr, b"err");
    assert_eq!(exit, 9);
}

#[tokio::test]
async fn client_write_and_read_file() {
    let (_dir, path) = spawn_agent().await;

    let file_dir = tempfile::tempdir().unwrap();
    let file_path = file_dir.path().join("test.bin");
    let file_path_str = file_path.to_string_lossy();

    let data = b"binary data \x00\x01\x02\xff";

    let mut conn = connect(&path).await;

    let bytes_written = conn
        .write_file(&file_path_str, data, None, false)
        .await
        .unwrap();
    assert_eq!(bytes_written, data.len() as u64);

    let read_back = conn.read_file(&file_path_str).await.unwrap();
    assert_eq!(read_back, data);
}

#[tokio::test]
async fn client_read_nonexistent_file() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let result = conn.read_file("/nonexistent/path/12345").await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("read failed"), "got: {err}");
}

#[tokio::test]
async fn client_multiple_operations() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;

    // Ping
    conn.ping().await.unwrap();

    // Exec
    let result = conn.exec("echo", &["one"], None, &[]).await.unwrap();
    assert_eq!(result.stdout.trim(), "one");

    // Another exec
    let result = conn.exec("echo", &["two"], None, &[]).await.unwrap();
    assert_eq!(result.stdout.trim(), "two");

    // Ping again
    conn.ping().await.unwrap();
}

#[tokio::test]
async fn agent_connection_from_raw_stream() {
    let (_dir, path) = spawn_agent().await;

    // Test using AgentConnection::new() with a raw stream
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut conn = AgentConnection::new(stream);
    conn.ping().await.unwrap();

    let result = conn.exec("echo", &["raw"], None, &[]).await.unwrap();
    assert_eq!(result.stdout.trim(), "raw");
}

#[tokio::test]
async fn ping_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::Ping));
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("boom")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.ping().await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "boom"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn ping_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::Ping));
        write_message(
            &mut server,
            &AgentResponse::Exec(ExecResponse {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.ping().await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

/// The host sends the action its backend exits on and learns which one the
/// guest will carry out; a guest may plan less than asked (a flush), never more.
#[tokio::test]
async fn shutdown_returns_the_action_the_agent_planned() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(
            req,
            AgentRequest::Shutdown {
                power: GuestPowerAction::Reboot
            }
        ));
        write_message(
            &mut server,
            &AgentResponse::ShuttingDown {
                power: GuestPowerAction::Reboot,
            },
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let planned = conn.shutdown(GuestPowerAction::Reboot).await.unwrap();
    assert_eq!(planned, GuestPowerAction::Reboot);
    server_task.await.unwrap();
}

#[tokio::test]
async fn shutdown_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::Shutdown { .. }));
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("disk is read-only")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shutdown(GuestPowerAction::PowerOff).await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "disk is read-only"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shutdown_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::Shutdown { .. }));
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shutdown(GuestPowerAction::Reboot).await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

/// The agent running on the host has no power control, so whatever the host
/// asks for it plans only a flush and keeps the connection usable.
#[tokio::test]
async fn shutdown_against_the_real_agent_is_answered_with_flush() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let planned = conn.shutdown(GuestPowerAction::Reboot).await.unwrap();
    assert_eq!(planned, GuestPowerAction::Flush);
    conn.ping().await.unwrap();
}

#[tokio::test]
async fn exec_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        match req {
            AgentRequest::Exec(r) => assert_eq!(r.command, "echo"),
            other => panic!("expected Exec request, got {other:?}"),
        }
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("exec failed in guest")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.exec("echo", &["x"], None, &[]).await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg.contains("exec failed")));
    server_task.await.unwrap();
}

/// A guest agent that does not implement the request it was sent reports a
/// code beside its message. The code has to reach the caller on every
/// request, not only on the session ones: it is what the API turns into
/// "refresh the image" instead of an internal error.
#[tokio::test]
async fn exec_keeps_the_code_of_a_classified_refusal() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let _req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        write_message(
            &mut server,
            &serde_json::json!({
                "type": "Error",
                "message": "unsupported request: unknown variant `Exec`",
                "code": "unsupported_request",
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.exec("echo", &["x"], None, &[]).await.unwrap_err();
    assert!(
        matches!(
            &err,
            AgentError::Rejected {
                code: AgentErrorCode::UnsupportedRequest,
                message
            } if message.starts_with("unsupported request: ")
        ),
        "{err:?}"
    );
    server_task.await.unwrap();
}

#[tokio::test]
async fn exec_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let _req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.exec("echo", &["x"], None, &[]).await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn read_file_invalid_base64_maps_to_agent_error() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::ReadFile(_)));
        write_message(
            &mut server,
            &AgentResponse::ReadFile(ReadFileResponse {
                data: "%%%".into(),
                size: 3,
                total_size: Some(3),
                modified_nanos: Some(1_700_000_000_000_000_000),
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.read_file("/tmp/test").await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg.contains("base64 decode failed")));
    server_task.await.unwrap();
}

/// An agent too old for ranged reads ignores `offset` and answers with the
/// start of the file. Handing those bytes back as the requested slice is how a
/// caller ends up with a file of exactly the right length and entirely the
/// wrong contents, so the mismatch is refused rather than returned. The tell is
/// the absent `total_size`: only an agent that honours ranges reports it.
#[tokio::test]
async fn a_legacy_agent_answering_a_ranged_read_from_the_start_is_an_error() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::ReadFile(_)));
        write_message(
            &mut server,
            &AgentResponse::ReadFile(ReadFileResponse {
                data: husker_agent_proto::base64_encode(b"the start of the file"),
                size: 21,
                total_size: None,
                modified_nanos: None,
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.read_file_range("/tmp/test", 4096, Some(1024)).await;
    let err = err.unwrap_err();
    assert!(
        matches!(err, AgentError::RangedReadUnsupported { offset, .. } if offset == 4096),
        "expected a refused range, got: {err}"
    );
    assert!(
        err.to_string().contains("rebuild or re-import the image"),
        "the message must name the fix: {err}"
    );
    server_task.await.unwrap();
}

/// The same legacy answer at offset 0 is kept, because the whole file it
/// returns does start where the caller asked. Refusing it too would leave a
/// chunking client unable to read anything at all from an older image, rather
/// than only files too big for one response. This is the positive control for
/// the test above: it proves the refusal keys on the offset and not merely on
/// the missing `total_size`.
#[tokio::test]
async fn a_legacy_agent_answering_from_offset_zero_is_accepted_as_the_whole_file() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::ReadFile(_)));
        write_message(
            &mut server,
            &AgentResponse::ReadFile(ReadFileResponse {
                data: husker_agent_proto::base64_encode(b"the whole file"),
                size: 14,
                total_size: None,
                modified_nanos: None,
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let read = conn.read_file_range("/tmp/test", 0, Some(4)).await.unwrap();
    assert_eq!(read.data, b"the whole file");
    assert_eq!(
        read.total_size, None,
        "the absent size is what tells the caller the range was not applied"
    );
    server_task.await.unwrap();
}

#[tokio::test]
async fn read_file_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::ReadFile(_)));
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.read_file("/tmp/test").await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn write_file_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::WriteFile(_)));
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn
        .write_file("/tmp/out", b"abc", Some(0o644), false)
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn write_file_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::WriteFile(_)));
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("write denied")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn
        .write_file("/tmp/out", b"abc", Some(0o644), false)
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "write denied"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_start_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        match req {
            AgentRequest::ShellStart(r) => {
                assert_eq!(r.command.as_deref(), Some("sh"));
                assert_eq!(r.cols, 120);
                assert_eq!(r.rows, 40);
                assert!(r.env.iter().any(|(k, v)| k == "TERM" && v == "xterm"));
            }
            other => panic!("expected ShellStart request, got {other:?}"),
        }
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("shell denied")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shell_start(Some("sh"), 120, 40).await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "shell denied"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_start_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::ShellStart(_)));
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shell_start(Some("sh"), 80, 24).await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_recv_invalid_base64_maps_to_agent_error() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        write_message(
            &mut server,
            &AgentResponse::ShellData(husker_agent_proto::ShellDataResponse { data: "***".into() }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shell_recv().await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg.contains("base64 decode failed")));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_recv_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        write_message(
            &mut server,
            &AgentResponse::WriteFile(WriteFileResponse { bytes_written: 1 }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shell_recv().await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_recv_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("shell failed")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.shell_recv().await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "shell failed"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_recv_parses_exit_event() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        write_message(
            &mut server,
            &AgentResponse::ShellExit(ShellExitResponse { exit_code: 7 }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    match conn.shell_recv().await.unwrap() {
        ShellEvent::Exit(code) => assert_eq!(code, 7),
        other => panic!("expected exit event, got {other:?}"),
    }
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_send_encodes_binary_payload() {
    let (client, mut server) = tokio::io::duplex(1024);
    let payload = b"\x00hello\xff".to_vec();
    let expected = payload.clone();
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        match req {
            AgentRequest::ShellData(r) => {
                let decoded = base64_decode(&r.data).unwrap();
                assert_eq!(decoded, expected);
            }
            other => panic!("expected shell data, got {other:?}"),
        }
    });

    let mut conn = AgentConnection::new(client);
    conn.shell_send(&payload).await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn shell_resize_sends_dimensions() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        match req {
            AgentRequest::ShellResize(r) => {
                assert_eq!(r.cols, 132);
                assert_eq!(r.rows, 43);
            }
            other => panic!("expected shell resize, got {other:?}"),
        }
    });

    let mut conn = AgentConnection::new(client);
    conn.shell_resize(132, 43).await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn guest_info_returns_addresses() {
    let (_dir, path) = spawn_agent().await;

    let mut conn = connect(&path).await;
    let info = conn.guest_info().await.expect("guest_info");
    // The host agent returns its own non-loopback IPv4 addresses.
    // In CI there is always at least one.
    for addr in &info.ipv4 {
        let ip: std::net::Ipv4Addr = addr.parse().expect("valid IPv4");
        assert!(!ip.is_loopback(), "loopback address returned: {ip}");
    }
}

#[tokio::test]
async fn guest_info_maps_agent_error_response() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::GuestInfo));
        write_message(
            &mut server,
            &AgentResponse::Error(ErrorResponse::new("no network info")),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.guest_info().await.unwrap_err();
    assert!(matches!(err, AgentError::Agent(msg) if msg == "no network info"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn guest_info_rejects_unexpected_response_variant() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::GuestInfo));
        write_message(&mut server, &AgentResponse::Pong)
            .await
            .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let err = conn.guest_info().await.unwrap_err();
    assert!(matches!(err, AgentError::UnexpectedResponse));
    server_task.await.unwrap();
}

#[tokio::test]
async fn guest_info_returns_info_with_addresses() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::GuestInfo));
        write_message(
            &mut server,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec!["192.0.2.7".into(), "198.51.100.1".into()],
                protocol_version: husker_agent_proto::PROTOCOL_VERSION,
            }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let info = conn.guest_info().await.unwrap();
    assert_eq!(info.ipv4, vec!["192.0.2.7", "198.51.100.1"]);
    assert_eq!(info.protocol_version, husker_agent_proto::PROTOCOL_VERSION);
    server_task.await.unwrap();
}

#[tokio::test]
async fn sessions_refuse_old_guest_without_sending_unknown_request() {
    let (client, mut server) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        assert!(matches!(
            read_message::<AgentRequest, _>(&mut server).await.unwrap(),
            Some(AgentRequest::GuestInfo)
        ));
        write_message(
            &mut server,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: 4,
            }),
        )
        .await
        .unwrap();
        assert!(
            read_message::<AgentRequest, _>(&mut server)
                .await
                .unwrap()
                .is_none()
        );
    });
    let mut connection = AgentConnection::new(client);
    let error = connection.session_list().await.unwrap_err();
    assert!(
        matches!(
            error,
            AgentError::SessionsUnsupported {
                reported: 4,
                required: 5
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("v5 required"));
    drop(connection);
    task.await.unwrap();
}

#[tokio::test]
async fn tunnel_relays_binary_guest_loopback_and_eof() {
    let (_dir, path) = spawn_agent().await;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut bytes = [0u8; 4];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [0, 255, 128, 42]);
        stream.write_all(&bytes).await.unwrap();
    });
    let mut tunnel = connect(&path).await.tunnel(port).await.unwrap();
    tunnel.write_all(&[0, 255, 128, 42]).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tunnel.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response, [0, 255, 128, 42]);
    task.await.unwrap();
    let error = connect(&path).await.tunnel(0).await.err().unwrap();
    assert!(error.to_string().contains("nonzero"));
}
#[tokio::test]
async fn restore_hook_negotiates_before_sending_and_preserves_old_guest_resume() {
    use husker_agent_proto::{
        AgentRequest, AgentResponse, GuestInfoResponse, read_message, write_message,
    };
    for required in [false, true] {
        let (host, mut guest) = tokio::net::UnixStream::pair().unwrap();
        let responder = tokio::spawn(async move {
            assert!(matches!(
                read_message::<AgentRequest, _>(&mut guest).await.unwrap(),
                Some(AgentRequest::GuestInfo)
            ));
            write_message(
                &mut guest,
                &AgentResponse::GuestInfo(GuestInfoResponse {
                    ipv4: vec![],
                    protocol_version: 4,
                }),
            )
            .await
            .unwrap();
            assert!(
                read_message::<AgentRequest, _>(&mut guest)
                    .await
                    .unwrap()
                    .is_none(),
                "old guest must never receive unsupported restore request"
            );
        });
        let mut connection = AgentConnection::new(host);
        let result = connection.restore_guest(required, None).await;
        if required {
            assert!(result.is_err());
        } else {
            assert!(!result.unwrap());
        }
        drop(connection);
        responder.await.unwrap();
    }
}

#[tokio::test]
async fn restore_hook_carries_fresh_clock_and_propagates_kernel_errors() {
    use husker_agent_proto::{
        AgentRequest, AgentResponse, ErrorResponse, GuestInfoResponse, read_message, write_message,
    };
    let (host, mut guest) = tokio::net::UnixStream::pair().unwrap();
    let responder = tokio::spawn(async move {
        let _ = read_message::<AgentRequest, _>(&mut guest).await.unwrap();
        write_message(
            &mut guest,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: 5,
            }),
        )
        .await
        .unwrap();
        let Some(AgentRequest::RestoreGuest(request)) =
            read_message::<AgentRequest, _>(&mut guest).await.unwrap()
        else {
            panic!("missing restore request");
        };
        assert!(request.require_vmgenid);
        assert_eq!(request.hostname.as_deref(), Some("clone-1"));
        assert!(request.unix_time_nanos < 1_000_000_000);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((request.unix_time_secs - now).abs() <= 1);
        write_message(
            &mut guest,
            &AgentResponse::Error(ErrorResponse::new("VMGenID unavailable")),
        )
        .await
        .unwrap();
    });
    let mut connection = AgentConnection::new(host);
    assert!(
        connection
            .restore_guest(true, Some("clone-1"))
            .await
            .unwrap_err()
            .to_string()
            .contains("VMGenID")
    );
    responder.await.unwrap();
}
#[tokio::test]
async fn stalled_session_response_has_a_bounded_transport_deadline() {
    let (host, mut guest) = tokio::io::duplex(4096);
    let responder = tokio::spawn(async move {
        assert!(matches!(
            read_message::<AgentRequest, _>(&mut guest).await.unwrap(),
            Some(AgentRequest::GuestInfo)
        ));
        write_message(
            &mut guest,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: 5,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            read_message::<AgentRequest, _>(&mut guest).await.unwrap(),
            Some(AgentRequest::SessionList)
        ));
        // Simulate a guest that accepts the request but never answers it.
        assert!(
            read_message::<AgentRequest, _>(&mut guest)
                .await
                .unwrap()
                .is_none()
        );
    });
    let mut connection = AgentConnection::new(host);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        connection.session_list(),
    )
    .await
    .expect("an unresponsive guest must not hold the host request forever");
    assert!(matches!(result, Err(AgentError::NotReady { .. })));
    drop(connection);
    responder.await.unwrap();
}

/// Ask a protocol 5 guest for its sessions and return what the host makes of
/// the raw `error` frame it answers with.
async fn session_list_refused_with(error: serde_json::Value) -> AgentError {
    let (host, mut guest) = tokio::io::duplex(4096);
    let responder = tokio::spawn(async move {
        assert!(matches!(
            read_message::<AgentRequest, _>(&mut guest).await.unwrap(),
            Some(AgentRequest::GuestInfo)
        ));
        write_message(
            &mut guest,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: 5,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            read_message::<AgentRequest, _>(&mut guest).await.unwrap(),
            Some(AgentRequest::SessionList)
        ));
        write_message(&mut guest, &error).await.unwrap();
    });
    let mut connection = AgentConnection::new(host);
    let error = connection.session_list().await.unwrap_err();
    drop(connection);
    responder.await.unwrap();
    error
}

#[tokio::test]
async fn session_refusals_are_classified_by_code_then_by_legacy_phrase() {
    let coded = session_list_refused_with(serde_json::json!({
        "type": "Error",
        "message": "session not found",
        "code": "session_not_found",
    }))
    .await;
    assert!(
        matches!(
            &coded,
            AgentError::Rejected {
                code: AgentErrorCode::SessionNotFound,
                message
            } if message == "session not found"
        ),
        "{coded:?}"
    );

    // A protocol 5 agent from husker 0.4.51 or 0.4.52 sends no code; its
    // message is the only classification available.
    let legacy = session_list_refused_with(serde_json::json!({
        "type": "Error",
        "message": "too many running sessions (limit 16)",
    }))
    .await;
    assert!(
        matches!(
            legacy,
            AgentError::Rejected {
                code: AgentErrorCode::TooManyRunningSessions,
                ..
            }
        ),
        "{legacy:?}"
    );

    // A code this host does not know still marks the refusal as classified,
    // and keeps the agent's message.
    let newer = session_list_refused_with(serde_json::json!({
        "type": "Error",
        "message": "sessions are frozen",
        "code": "from_a_newer_agent",
    }))
    .await;
    assert!(
        matches!(
            &newer,
            AgentError::Rejected {
                code: AgentErrorCode::Unknown,
                message
            } if message == "sessions are frozen"
        ),
        "{newer:?}"
    );

    // Without a code or a known phrase the refusal stays unclassified.
    let unclassified = session_list_refused_with(serde_json::json!({
        "type": "Error",
        "message": "starting session command: No such file or directory (os error 2)",
    }))
    .await;
    assert!(
        matches!(
            &unclassified,
            AgentError::Agent(message)
                if message == "starting session command: No such file or directory (os error 2)"
        ),
        "{unclassified:?}"
    );
}

/// An agent older than protocol v2 has no append path and truncates on every
/// write, so a chunked upload against it would end as its last chunk alone,
/// reported as success. The refusal has to come before any bytes reach the
/// guest: the scripted agent ends after answering the version query, so a
/// write sent anyway shows up as a second message it must never see.
#[tokio::test]
async fn an_append_write_is_refused_before_reaching_a_guest_without_append_support() {
    let required = husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND;
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(
            matches!(req, AgentRequest::GuestInfo),
            "the guest's version is asked before anything is written, got {req:?}"
        );
        write_message(
            &mut server,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: required - 1,
            }),
        )
        .await
        .unwrap();
        assert!(
            read_message::<AgentRequest, _>(&mut server)
                .await
                .unwrap()
                .is_none(),
            "no write may reach a guest that would truncate it"
        );
    });

    let mut conn = AgentConnection::new(client);
    let err = conn
        .write_file("/tmp/out", b"chunk two", None, true)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            AgentError::AppendUnsupported { reported, required: r } if reported == required - 1 && r == required
        ),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("last chunk") && text.contains("current husker-agent"),
        "the message must say what would go wrong and how to fix it: {text}"
    );
    drop(conn);
    server_task.await.unwrap();
}

/// A guest at or above protocol v2 is asked its version and then gets the
/// write. A truncating write never asks, since it is safe on any guest.
#[tokio::test]
async fn an_append_write_reaches_a_guest_that_supports_it() {
    let (client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let req: AgentRequest = read_message(&mut server).await.unwrap().unwrap();
        assert!(matches!(req, AgentRequest::GuestInfo), "got {req:?}");
        write_message(
            &mut server,
            &AgentResponse::GuestInfo(GuestInfoResponse {
                ipv4: vec![],
                protocol_version: husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND,
            }),
        )
        .await
        .unwrap();
        match read_message(&mut server).await.unwrap().unwrap() {
            AgentRequest::WriteFile(write) => {
                assert!(write.append);
                assert_eq!(write.path, "/tmp/out");
            }
            other => panic!("expected the write to follow the version check, got {other:?}"),
        }
        write_message(
            &mut server,
            &AgentResponse::WriteFile(WriteFileResponse { bytes_written: 9 }),
        )
        .await
        .unwrap();
    });

    let mut conn = AgentConnection::new(client);
    let written = conn
        .write_file("/tmp/out", b"chunk two", None, true)
        .await
        .unwrap();
    assert_eq!(written, 9);
    server_task.await.unwrap();
}
