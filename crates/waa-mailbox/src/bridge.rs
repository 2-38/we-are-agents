use std::io::{self, BufRead, BufReader, Read, Write};

use serde_json::{Map, Value, json};
use waa_core::NetworkTransport;

use crate::error::MailboxError;
use crate::mailbox::AgentMailbox;

pub const MAX_BRIDGE_INPUT_BYTES: usize = 1024 * 1024;

/// Serves restricted JSONL operations on process stdin/stdout for one bound mailbox.
pub fn serve_bridge<R: NetworkTransport>(mailbox: &AgentMailbox<R>) -> Result<(), MailboxError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    serve_bridge_io(mailbox, &mut reader, &mut writer)
}

/// Serves restricted JSONL operations on arbitrary `BufRead`/`Write` streams (testable).
pub fn serve_bridge_io<R, In, Out>(
    mailbox: &AgentMailbox<R>,
    reader: &mut In,
    writer: &mut Out,
) -> Result<(), MailboxError>
where
    R: NetworkTransport,
    In: BufRead,
    Out: Write,
{
    loop {
        let mut line = Vec::new();
        let read = reader
            .by_ref()
            .take((MAX_BRIDGE_INPUT_BYTES as u64) + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| MailboxError::msg("Invalid bridge input frame"))?;
        if read == 0 {
            return Ok(());
        }
        if line.len() > MAX_BRIDGE_INPUT_BYTES || !line.ends_with(b"\n") {
            return Err(MailboxError::msg("Invalid bridge input frame"));
        }

        let mut request_id: Value = Value::Null;
        let response = match parse_and_dispatch(mailbox, &line, &mut request_id) {
            Ok(result) => json!({
                "id": request_id,
                "ok": true,
                "result": result,
            }),
            Err(_) => json!({
                "id": request_id,
                "ok": false,
                "error": format!("{} mailbox operation failed", mailbox.label()),
            }),
        };

        let encoded = serde_json::to_string(&response)
            .map_err(|_| MailboxError::msg("Failed serializing bridge response"))?;
        writer
            .write_all(encoded.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|_| MailboxError::msg("Failed writing bridge response"))?;
    }
}

fn parse_and_dispatch<R: NetworkTransport>(
    mailbox: &AgentMailbox<R>,
    line: &[u8],
    request_id: &mut Value,
) -> Result<Value, MailboxError> {
    let request: Value =
        serde_json::from_slice(line).map_err(|_| MailboxError::msg("Invalid bridge request"))?;
    let obj = request
        .as_object()
        .ok_or_else(|| MailboxError::msg("Invalid bridge request"))?;

    let id_val = obj
        .get("id")
        .ok_or_else(|| MailboxError::msg("Invalid bridge request ID"))?;
    // Reject booleans, floats, strings, negative integers.
    let valid_id = match id_val {
        Value::Number(n) => n.as_u64().is_some() && !n.is_f64(),
        _ => false,
    };
    if !valid_id {
        return Err(MailboxError::msg("Invalid bridge request ID"));
    }
    *request_id = id_val.clone();

    let empty = Map::new();
    let args = match obj.get("args") {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => return Err(MailboxError::msg("Invalid bridge arguments")),
    };

    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| MailboxError::msg("Unsupported bridge operation or fields"))?;

    mailbox.call(op, args)
}
