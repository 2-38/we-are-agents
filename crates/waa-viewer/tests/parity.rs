//! Golden parity with the former Python viewer (`history.py` at commit 057dc85, main #21).
//! Fixtures and Python's recorded output come from `tests/fixtures/parity/generate.py`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use common::{config, private_root};
use waa_viewer::history::{digest, read_history, timestamp_ms};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/parity")
}

fn expected() -> Value {
    serde_json::from_str(&fs::read_to_string(fixtures().join("expected.json")).unwrap()).unwrap()
}

/// Python's room (`subtitle` and Japanese placeholder labels) in the new contract.
fn to_contract(room: &Value) -> Value {
    let subtitle = room["subtitle"].as_str().unwrap();
    let mut out = Map::new();
    out.insert("id".into(), room["id"].clone());
    out.insert("name".into(), room["name"].clone());
    if let Some(thread) = subtitle.strip_prefix("グループ · ") {
        out.insert("kind".into(), json!("group"));
        out.insert("thread".into(), json!(thread));
    } else {
        let scope = match subtitle {
            "個別 · 保存済みの送受信" => "archived",
            "個別 · 検証済みの受信のみ" => "received",
            other => panic!("unknown subtitle {other:?}"),
        };
        out.insert("kind".into(), json!("direct"));
        out.insert("scope".into(), json!(scope));
    }
    let group = out["kind"] == "group";
    let messages = room["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| {
            let mut message = message.clone();
            let placeholder = if group {
                "参加者"
            } else if message["mine"] == true {
                "自分"
            } else {
                ""
            };
            if message["label"] == placeholder {
                message["label"] = Value::Null;
            }
            message
        })
        .collect();
    out.insert("messages".into(), Value::Array(messages));
    Value::Object(out)
}

#[test]
fn history_matches_python_for_the_golden_fixtures() {
    let expected = expected();
    let (_dir, root) = private_root();
    for entry in fs::read_dir(fixtures()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "sqlite3") {
            fs::copy(&path, root.join(path.file_name().unwrap())).unwrap();
        }
    }
    let mut value = expected["config"].clone();
    let absolute = |name: &Value| json!(root.join(name.as_str().unwrap()));
    value["groups"] = absolute(&value["groups"]);
    for scope in value["direct"].as_array_mut().unwrap() {
        for key in ["ledger", "inbox", "received", "sent"] {
            if let Some(name) = scope.get(key).cloned() {
                scope[key] = absolute(&name);
            }
        }
    }

    let rooms = serde_json::to_value(read_history(&config(value)).unwrap()).unwrap();
    let python: Vec<Value> = expected["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(to_contract)
        .collect();
    assert!(
        python.len() >= 6
            && python
                .iter()
                .all(|room| !room["messages"].as_array().unwrap().is_empty())
    );
    let rust = rooms.as_array().unwrap();
    assert_eq!(rust.len(), python.len());
    for (rust, python) in rust.iter().zip(&python) {
        assert_eq!(rust, python);
    }
}

#[test]
fn digests_match_python_json_dumps() {
    for vector in expected()["digests"].as_array().unwrap() {
        let fields: Vec<&str> = vector["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap())
            .collect();
        assert_eq!(
            digest(&fields),
            vector["digest"].as_str().unwrap(),
            "{fields:?}"
        );
    }
}

#[test]
fn canonical_payload_bytes_match_python_json_dumps() {
    for vector in expected()["canonical"].as_array().unwrap() {
        let bytes = waa_identity::canonical_json_bytes(&vector["payload"]).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            vector["json"].as_str().unwrap()
        );
    }
}

/// Rust never disagrees with Python on a value: it either returns Python's milliseconds or
/// skips the row. RFC 3339 shapes (the ones WAA writes) must always parse.
#[test]
fn timestamps_never_disagree_with_python() {
    let mut parsed = 0;
    for vector in expected()["timestamps"].as_array().unwrap() {
        let text = vector["text"].as_str().unwrap();
        let rust = timestamp_ms(text);
        if let Some(ms) = rust {
            assert_eq!(Some(ms), vector["ms"].as_i64(), "{text}");
            parsed += 1;
        }
    }
    assert_eq!(parsed, 15, "every RFC 3339 vector parses");
}
