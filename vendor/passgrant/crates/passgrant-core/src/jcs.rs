use serde::Serialize;
use serde_json::Value;

use crate::error::{PassgrantError, Result};

/// Serializes any `Serialize` value into RFC 8785 JSON Canonicalization Scheme (JCS).
pub fn canonicalize_serializable<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    let json_value = serde_json::to_value(value).map_err(|e| {
        PassgrantError::bad_request(
            "jcs_serialize_error",
            format!("Failed to convert value to JSON: {e}"),
        )
    })?;
    canonicalize_value(&json_value)
}

/// Canonicalizes a `serde_json::Value` according to RFC 8785 (JCS):
/// - Object keys sorted by UTF-16 code unit order (RFC 8785 Section 3.2.3).
/// - Numbers formatted per ES6 `Number.prototype.toString()` via `ryu-js`, normalizing `-0` to `0`.
/// - Strings escaped per RFC 8785 Section 3.2.2.2.
/// - No insignificant whitespace.
pub fn canonicalize_value(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => write_canonical_number(num, out)?,
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_number(num: &serde_json::Number, out: &mut String) -> Result<()> {
    if let Some(i) = num.as_i64() {
        out.push_str(&i.to_string());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        out.push_str(&u.to_string());
        return Ok(());
    }
    let f = num.as_f64().ok_or_else(|| {
        PassgrantError::bad_request(
            "jcs_invalid_number",
            "Unsupported JSON number for RFC 8785 JCS",
        )
    })?;
    if !f.is_finite() {
        return Err(PassgrantError::bad_request(
            "jcs_non_finite_number",
            "RFC 8785 JCS does not permit NaN or Infinity",
        ));
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    let mut buf = ryu_js::Buffer::new();
    out.push_str(buf.format_finite(f));
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn cmp_utf16_code_units(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
