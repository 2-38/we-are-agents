use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::error::NetworkError;

/// Maximum NDJSON response line size accepted from the local engine socket (16 MiB).
pub const MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Transport abstraction for the local WAA engine IPC protocol.
pub trait NetworkTransport: Send {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, NetworkError>;
}

/// Same-user Unix domain socket NDJSON client for `<network_state>/waa.sock`.
pub struct NetworkClient {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    sequence: u64,
}

impl NetworkClient {
    pub fn connect(state: &Path) -> Result<Self, NetworkError> {
        Self::connect_with_timeout(state, Duration::from_secs(15))
    }

    pub fn connect_with_timeout(state: &Path, timeout: Duration) -> Result<Self, NetworkError> {
        let sock_path = state.join("waa.sock");
        let stream = UnixStream::connect(&sock_path).map_err(NetworkError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        let reader_stream = stream.try_clone().map_err(NetworkError::Io)?;
        Ok(Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
            sequence: 0,
        })
    }
}

impl NetworkTransport for NetworkClient {
    fn request(&mut self, op: &str, mut fields: Map<String, Value>) -> Result<Value, NetworkError> {
        self.sequence += 1;
        let expected_id = self.sequence;
        fields.insert("id".to_string(), Value::from(expected_id));
        fields.insert("op".to_string(), Value::from(op));

        let mut encoded = serde_json::to_vec(&Value::Object(fields))
            .map_err(|_| NetworkError::Protocol("Cannot serialize engine request.".to_string()))?;
        encoded.push(b'\n');

        self.writer.write_all(&encoded).map_err(NetworkError::Io)?;
        self.writer.flush().map_err(NetworkError::Io)?;

        read_ndjson_response(&mut self.reader, expected_id)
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
pub fn read_ndjson_response_bounded<R: BufRead>(
    reader: &mut R,
    expected_id: u64,
    max_line_bytes: usize,
) -> Result<Value, NetworkError> {
    let limit = (max_line_bytes as u64).saturating_add(1);
    loop {
        let mut line = Vec::new();
        let read = reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut line)
            .map_err(NetworkError::Io)?;
        if read == 0 {
            return Err(NetworkError::Disconnected(
                "Engine closed the connection before a complete response.".to_string(),
            ));
        }
        if line.len() > max_line_bytes {
            return Err(NetworkError::Protocol(
                "Engine response exceeded maximum line size.".to_string(),
            ));
        }
        if !line.ends_with(b"\n") {
            return Err(NetworkError::Disconnected(
                "Engine closed the connection before a complete response.".to_string(),
            ));
        }
        let response: Value = serde_json::from_slice(&line).map_err(|_| {
            NetworkError::Protocol("Invalid JSON response from engine.".to_string())
        })?;
        if response.get("event").and_then(Value::as_str) == Some("deliver") {
            continue;
        }
        if response.get("id").and_then(Value::as_u64) != Some(expected_id) {
            return Err(NetworkError::Protocol(
                "Unexpected engine response id.".to_string(),
            ));
        }
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            let err_msg = response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Engine refused the request.");
            return Err(NetworkError::Protocol(err_msg.to_string()));
        }
        return Ok(response.get("result").cloned().unwrap_or(Value::Null));
    }
}
