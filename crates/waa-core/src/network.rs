use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value};

use crate::error::NetworkError;

/// Maximum NDJSON response line size accepted from the local engine socket (64 MiB).
///
/// The engine permits message bodies up to 64 KiB and returns up to 64 messages per `inbox`
/// response, embedding each body in both `messages[].body` and `text`. Even under worst-case
/// JSON escaping (6x expansion for C0 control characters: 64 * 65,536 * 6 * 2 = 48 MiB) plus
/// metadata and trailing newline, every legitimate response fits comfortably below 64 MiB while
/// still enforcing a finite read bound.
pub const MAX_NDJSON_LINE_BYTES: usize = 64 * 1024 * 1024;

/// Transport abstraction for the local WAA engine IPC protocol.
pub trait NetworkTransport: Send {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, NetworkError>;
}

struct ActiveConn {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    sequence: u64,
}

/// Same-user Unix domain socket NDJSON client for `<network_state>/waa.sock`.
pub struct NetworkClient {
    sock_path: PathBuf,
    timeout: Duration,
    max_line_bytes: usize,
    conn: Option<ActiveConn>,
}

impl NetworkClient {
    pub fn connect(state: &Path) -> Result<Self, NetworkError> {
        Self::connect_with_timeout(state, Duration::from_secs(15))
    }

    pub fn connect_with_timeout(state: &Path, timeout: Duration) -> Result<Self, NetworkError> {
        let sock_path = state.join("waa.sock");
        let conn = Self::open_connection(&sock_path, timeout)?;
        Ok(Self {
            sock_path,
            timeout,
            max_line_bytes: MAX_NDJSON_LINE_BYTES,
            conn: Some(conn),
        })
    }

    /// Overrides the maximum NDJSON response line size accepted by this client.
    pub fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Self {
        self.max_line_bytes = max_line_bytes;
        self
    }

    fn open_connection(sock_path: &Path, timeout: Duration) -> Result<ActiveConn, NetworkError> {
        let stream = UnixStream::connect(sock_path).map_err(NetworkError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        let reader_stream = stream.try_clone().map_err(NetworkError::Io)?;
        Ok(ActiveConn {
            writer: stream,
            reader: BufReader::new(reader_stream),
            sequence: 0,
        })
    }

    fn drop_connection(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = conn.writer.shutdown(Shutdown::Both);
        }
    }
}

impl NetworkTransport for NetworkClient {
    fn request(&mut self, op: &str, mut fields: Map<String, Value>) -> Result<Value, NetworkError> {
        if self.conn.is_none() {
            self.conn = Some(Self::open_connection(&self.sock_path, self.timeout)?);
        }
        let max_line_bytes = self.max_line_bytes;
        let conn = self
            .conn
            .as_mut()
            .expect("active connection must be initialized");
        let expected_id = conn.sequence + 1;
        fields.insert("id".to_string(), Value::from(expected_id));
        fields.insert("op".to_string(), Value::from(op));

        let mut encoded = serde_json::to_vec(&Value::Object(fields))
            .map_err(|_| NetworkError::Protocol("Cannot serialize engine request.".to_string()))?;
        encoded.push(b'\n');
        conn.sequence = expected_id;

        if let Err(err) = conn
            .writer
            .write_all(&encoded)
            .and_then(|_| conn.writer.flush())
        {
            self.drop_connection();
            return Err(NetworkError::Io(err));
        }

        let (res, keep_conn) =
            read_ndjson_response_inner(&mut conn.reader, expected_id, max_line_bytes);
        if !keep_conn {
            // Discard broken or frame-desynchronized sockets immediately (without draining
            // unbounded trailing bytes) so the next RPC opens a clean connection.
            self.drop_connection();
        }
        res
    }
}

/// Helper for parsing NDJSON responses from any `BufRead` (used for protocol tests).
pub fn read_ndjson_response<R: BufRead>(
    reader: &mut R,
    expected_id: u64,
) -> Result<Value, NetworkError> {
    read_ndjson_response_bounded(reader, expected_id, MAX_NDJSON_LINE_BYTES)
}

/// Bounded variant of [`read_ndjson_response`] enforcing a maximum line size in bytes.
///
/// When a response exceeds `max_line_bytes`, reading stops immediately without draining the
/// remainder of the line and returns [`NetworkError::Disconnected`] so callers and
/// [`NetworkClient`] discard the desynchronized stream instead of reusing it.
pub fn read_ndjson_response_bounded<R: BufRead>(
    reader: &mut R,
    expected_id: u64,
    max_line_bytes: usize,
) -> Result<Value, NetworkError> {
    read_ndjson_response_inner(reader, expected_id, max_line_bytes).0
}

fn read_ndjson_response_inner<R: BufRead>(
    reader: &mut R,
    expected_id: u64,
    max_line_bytes: usize,
) -> (Result<Value, NetworkError>, bool) {
    let limit = (max_line_bytes as u64).saturating_add(1);
    loop {
        let mut line = Vec::new();
        let read = match reader.by_ref().take(limit).read_until(b'\n', &mut line) {
            Ok(n) => n,
            Err(err) => return (Err(NetworkError::Io(err)), false),
        };
        if read == 0 {
            return (
                Err(NetworkError::Disconnected(
                    "Engine closed the connection before a complete response.".to_string(),
                )),
                false,
            );
        }
        if line.len() > max_line_bytes {
            return (
                Err(NetworkError::Disconnected(
                    "Engine response exceeded maximum line size; connection closed.".to_string(),
                )),
                false,
            );
        }
        if !line.ends_with(b"\n") {
            return (
                Err(NetworkError::Disconnected(
                    "Engine closed the connection before a complete response.".to_string(),
                )),
                false,
            );
        }
        let response: Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => {
                return (
                    Err(NetworkError::Protocol(
                        "Invalid JSON response from engine.".to_string(),
                    )),
                    false,
                );
            }
        };
        if response.get("event").and_then(Value::as_str) == Some("deliver") {
            continue;
        }
        if response.get("id").and_then(Value::as_u64) != Some(expected_id) {
            return (
                Err(NetworkError::Protocol(
                    "Unexpected engine response id.".to_string(),
                )),
                false,
            );
        }
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            let err_msg = response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Engine refused the request.");
            return (Err(NetworkError::Protocol(err_msg.to_string())), true);
        }
        return (
            Ok(response.get("result").cloned().unwrap_or(Value::Null)),
            true,
        );
    }
}
