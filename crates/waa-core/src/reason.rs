use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::error::ReasonError;

/// Transport abstraction for the local Reason Network engine IPC protocol.
pub trait ReasonTransport: Send {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, ReasonError>;
}

/// Same-user Unix domain socket NDJSON client for `<reason_state>/network.sock`.
pub struct ReasonClient {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    sequence: u64,
}

impl ReasonClient {
    pub fn connect(state: &Path) -> Result<Self, ReasonError> {
        Self::connect_with_timeout(state, Duration::from_secs(15))
    }

    pub fn connect_with_timeout(state: &Path, timeout: Duration) -> Result<Self, ReasonError> {
        let sock_path = state.join("network.sock");
        let stream = UnixStream::connect(&sock_path).map_err(ReasonError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(ReasonError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(ReasonError::Io)?;
        let reader_stream = stream.try_clone().map_err(ReasonError::Io)?;
        Ok(Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
            sequence: 0,
        })
    }
}

impl ReasonTransport for ReasonClient {
    fn request(&mut self, op: &str, mut fields: Map<String, Value>) -> Result<Value, ReasonError> {
        self.sequence += 1;
        let expected_id = self.sequence;
        fields.insert("id".to_string(), Value::from(expected_id));
        fields.insert("op".to_string(), Value::from(op));

        let mut encoded = serde_json::to_vec(&Value::Object(fields))
            .map_err(|_| ReasonError::Protocol("Cannot serialize engine request.".to_string()))?;
        encoded.push(b'\n');

        self.writer.write_all(&encoded).map_err(ReasonError::Io)?;
        self.writer.flush().map_err(ReasonError::Io)?;

        loop {
            let mut line = Vec::new();
            let read = self
                .reader
                .read_until(b'\n', &mut line)
                .map_err(ReasonError::Io)?;
            if read == 0 || !line.ends_with(b"\n") {
                return Err(ReasonError::Disconnected(
                    "Engine closed the connection before a complete response.".to_string(),
                ));
            }
            let response: Value = serde_json::from_slice(&line).map_err(|_| {
                ReasonError::Protocol("Invalid JSON response from engine.".to_string())
            })?;

            if response.get("id").and_then(Value::as_u64) != Some(expected_id) {
                if response.get("event").and_then(Value::as_str) == Some("deliver") {
                    // Pull clients acknowledge only after explicitly reading their inbox.
                    continue;
                }
                return Err(ReasonError::Protocol(
                    "Unexpected engine response id.".to_string(),
                ));
            }

            if response.get("ok").and_then(Value::as_bool) != Some(true) {
                let err_msg = response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Engine refused the request.");
                return Err(ReasonError::Protocol(err_msg.to_string()));
            }

            return Ok(response.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

/// Helper for parsing NDJSON responses from any `BufRead` (used for protocol tests).
pub fn read_ndjson_response<R: BufRead>(
    reader: &mut R,
    expected_id: u64,
) -> Result<Value, ReasonError> {
    loop {
        let mut line = Vec::new();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(ReasonError::Io)?;
        if read == 0 || !line.ends_with(b"\n") {
            return Err(ReasonError::Disconnected(
                "Engine closed the connection before a complete response.".to_string(),
            ));
        }
        let response: Value = serde_json::from_slice(&line)
            .map_err(|_| ReasonError::Protocol("Invalid JSON response from engine.".to_string()))?;
        if response.get("id").and_then(Value::as_u64) != Some(expected_id) {
            if response.get("event").and_then(Value::as_str) == Some("deliver") {
                continue;
            }
            return Err(ReasonError::Protocol(
                "Unexpected engine response id.".to_string(),
            ));
        }
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            let err_msg = response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Engine refused the request.");
            return Err(ReasonError::Protocol(err_msg.to_string()));
        }
        return Ok(response.get("result").cloned().unwrap_or(Value::Null));
    }
}
