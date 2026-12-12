//! Shared Firecracker vsock UDS CONNECT handshake helpers.

use std::path::Path;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, thiserror::Error)]
pub enum VsockConnectError {
    #[error("connect failed: {0}")]
    Connect(std::io::Error),
    #[error("vsock handshake write failed: {0}")]
    HandshakeWrite(std::io::Error),
    #[error("vsock handshake read failed: {0}")]
    HandshakeRead(std::io::Error),
    #[error("vsock CONNECT rejected (port {0})")]
    Rejected(u32),
    #[error("vsock handshake timed out after {0:?}")]
    HandshakeTimeout(std::time::Duration),
}

/// Maximum time to wait for Firecracker's vsock CONNECT handshake. A stuck VMM
/// that accepts the connection but never replies must not hang the caller's
/// request (e.g. an exec/shell HTTP request) indefinitely.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Maximum response line length for Firecracker's `OK <local_port>\n` reply.
const MAX_HANDSHAKE_LINE_BYTES: usize = 128;

/// Connect to Firecracker's vsock UDS and perform the CONNECT handshake.
///
/// Reads the handshake reply one byte at a time into a small stack buffer
/// instead of wrapping the stream in a `BufReader` so no guest-sent bytes
/// arriving immediately after `OK <port>\n` are ever buffered and discarded
/// when returning the raw `UnixStream`.
pub async fn connect_firecracker_vsock(
    vsock_uds_path: &Path,
    port: u32,
) -> Result<tokio::net::UnixStream, VsockConnectError> {
    let mut stream = tokio::net::UnixStream::connect(vsock_uds_path)
        .await
        .map_err(VsockConnectError::Connect)?;

    let mut line = [0u8; MAX_HANDSHAKE_LINE_BYTES];
    let mut len = 0usize;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream
            .write_all(format!("CONNECT {port}\n").as_bytes())
            .await
            .map_err(VsockConnectError::HandshakeWrite)?;
        loop {
            let mut byte = [0u8; 1];
            let n = stream
                .read(&mut byte)
                .await
                .map_err(VsockConnectError::HandshakeRead)?;
            if n == 0 {
                break;
            }
            if len >= MAX_HANDSHAKE_LINE_BYTES {
                return Err(VsockConnectError::HandshakeRead(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "vsock handshake line exceeds 128 bytes",
                )));
            }
            line[len] = byte[0];
            len += 1;
            if byte[0] == b'\n' {
                break;
            }
        }
        Ok::<(), VsockConnectError>(())
    })
    .await
    .map_err(|_| VsockConnectError::HandshakeTimeout(HANDSHAKE_TIMEOUT))??;

    let response = std::str::from_utf8(&line[..len]).map_err(|e| {
        VsockConnectError::HandshakeRead(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })?;
    if !response.starts_with("OK ") {
        return Err(VsockConnectError::Rejected(port));
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_firecracker_vsock_success() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"OK 123\n")
                .await
                .unwrap();
        });

        let _stream = connect_firecracker_vsock(&sock_path, 52).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn connect_firecracker_vsock_times_out_on_silent_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        // Accept the connection but never send the OK line: without a timeout
        // the handshake read would block forever and hang the caller's request.
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let err = connect_firecracker_vsock(&sock_path, 52).await.unwrap_err();
        assert!(matches!(err, VsockConnectError::HandshakeTimeout(_)));
    }

    #[tokio::test]
    async fn connect_firecracker_vsock_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"ERR bad\n")
                .await
                .unwrap();
        });

        let err = connect_firecracker_vsock(&sock_path, 52).await.unwrap_err();
        assert!(matches!(err, VsockConnectError::Rejected(52)));
    }

    #[tokio::test]
    async fn connect_firecracker_vsock_reports_a_malformed_handshake_as_a_read_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        // A reply that is not UTF-8 cannot be an OK line, and it is not a
        // rejection either: the peer is not speaking the handshake protocol.
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"\xff\n")
                .await
                .unwrap();
        });

        let err = connect_firecracker_vsock(&sock_path, 52).await.unwrap_err();
        assert!(
            matches!(err, VsockConnectError::HandshakeRead(_)),
            "expected a handshake read failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn connect_firecracker_vsock_reports_a_missing_socket_as_a_connect_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing.vsock");

        let err = connect_firecracker_vsock(&missing, 52).await.unwrap_err();
        assert!(
            matches!(err, VsockConnectError::Connect(ref io) if io.kind() == std::io::ErrorKind::NotFound),
            "expected a connect failure for a missing socket, got {err:?}"
        );
    }

    #[tokio::test]
    async fn connect_firecracker_vsock_preserves_immediate_guest_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();
            // Send the handshake line and the guest's first payload in one write.
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"OK 123\nHELLO-GUEST")
                .await
                .unwrap();
        });

        let mut stream = connect_firecracker_vsock(&sock_path, 52).await.unwrap();
        let mut payload = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut payload)
            .await
            .unwrap();
        assert_eq!(payload, b"HELLO-GUEST");
    }
}
