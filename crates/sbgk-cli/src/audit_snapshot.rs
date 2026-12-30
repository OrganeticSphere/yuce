//! Read one verified journal epoch. Both transports use the same argument and
//! error contract. Only the kernel chooses a frame boundary and builds the cone.

use super::try_parse_args;
use sbgk_core::audit::snapshot::{read_snapshot_from_wal, snapshot_error_json, SnapshotRequest};
use serde_json::{json, Value};
use std::path::Path;

pub(super) const FLAGS: &[&str] = &["wal", "target", "expect-run-id", "expect-wal-head", "expect-tape-roots", "tape-dir", "max-records", "max-bytes"];

pub(super) fn schema() -> Value {
    json!({
        "type": "object", "additionalProperties": false,
        "properties": {
            "targets": {"type": ["array", "null"], "minItems": 1,
                        "items": {"type": "string", "pattern": "^([0-9a-f]{64}|@[0-9a-f]{16})$"}},
            "expect_run_id": {"type": "string"},
            "expect_wal_head": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "expect_tape_roots": {"type": "object", "additionalProperties": {"type":"string", "pattern":"^[0-9a-f]{64}$"}},
            "max_records": {"type": "integer", "minimum": 0},
            "max_bytes": {"type": "integer", "minimum": 0}
        }
    })
}

fn bad() -> Value {
    snapshot_error_json("BAD_ARGUMENT", "invalid audit snapshot arguments")
}

pub(super) fn request(args: &Value) -> Result<SnapshotRequest, Value> {
    let mut req = SnapshotRequest::default();
    for (key, val) in args.as_object().ok_or_else(bad)? {
        let string = |v: &Value| v.as_str().map(str::to_owned).ok_or_else(bad);
        let size = || val.as_u64().and_then(|n| usize::try_from(n).ok()).ok_or_else(bad);
        match key.as_str() {
            "targets" if val.is_null() => {}
            "targets" => req.targets = Some(val.as_array().ok_or_else(bad)?.iter().map(string).collect::<Result<_, _>>()?),
            "expect_run_id" => req.expect_run_id = Some(string(val)?),
            "expect_wal_head" => {
                let head = string(val)?;
                if head.len() != 64 || !head.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(bad());
                }
                req.expect_wal_head = Some(head);
            }
            "expect_tape_roots" => {
                for (id, value) in val.as_object().ok_or_else(bad)? {
                    let root = string(value)?;
                    if id.trim().is_empty() || root.len() != 64 || !root.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                        return Err(bad());
                    }
                    req.expect_tape_roots.insert(id.clone(), root);
                }
            }
            "max_records" => req.max_records = Some(size()?),
            "max_bytes" => req.max_bytes = Some(size()?),
            _ => return Err(bad()),
        }
    }
    Ok(req)
}

// The kernel diagnostics can contain the real head, run name, invalid token
// or a replay error. Never forward untrusted or journal text in an error.
pub(super) fn response(out: Value) -> Value {
    if out["status"] != "error" {
        return out;
    }
    let code = out["error"]["code"].as_str().unwrap_or("WAL_VERIFICATION_FAILED");
    let message = match code {
        "HEAD_MISMATCH" => "journal head differs from the expected head",
        "RUN_ID_MISMATCH" => "run differs from the expected run",
        "BAD_TARGET_IDENTIFIER" => "supply one or more full lowercase record ids or @ plus 16 lowercase hex digits",
        "UNKNOWN_TARGET_RECORD" => "target absent from this snapshot",
        "AMBIGUOUS_RECORD_PREFIX" => "use a full record id for this target",
        "SNAPSHOT_LIMIT_EXCEEDED" => "complete snapshot exceeds the requested limit",
        "TORN_WAL_TAIL" => "incomplete final journal frame",
        _ => "a verified snapshot is unavailable",
    };
    snapshot_error_json(code, message)
}

fn cli_args(raw: Vec<String>) -> Result<(String, SnapshotRequest), Value> {
    let a = try_parse_args(raw).map_err(|_| bad())?;
    if !a.pos.is_empty() || !a.sw.is_empty() || a.duplicates.iter().any(|key| key != "target") || a.kv.keys().any(|k| !FLAGS.contains(&k.as_str())) {
        return Err(bad());
    }
    let wal = a.get("wal").filter(|p| !p.is_empty()).ok_or_else(bad)?.to_owned();
    let mut args = json!({});
    for key in ["expect-run-id", "expect-wal-head"] {
        if let Some(v) = a.get(key) {
            args[key.replace('-', "_")] = json!(v);
        }
    }
    for key in ["max-records", "max-bytes"] {
        if let Some(v) = a.get(key) {
            if !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            args[key.replace('-', "_")] = json!(v.parse::<u64>().map_err(|_| bad())?);
        }
    }
    if !a.targets.is_empty() {
        args["targets"] = json!(a.targets);
    }
    if let Some(pairs) = a.get("expect-tape-roots") {
        let mut roots = serde_json::Map::new();
        for pair in pairs.split(',') {
            let (id, root) = pair.rsplit_once('=').ok_or_else(bad)?;
            if roots.insert(id.to_owned(), json!(root)).is_some() {
                return Err(bad());
            }
        }
        args["expect_tape_roots"] = Value::Object(roots);
    }
    let mut req = request(&args)?;
    req.tape_dir = a.get("tape-dir").map(Into::into);
    Ok((wal, req))
}

pub(super) fn cmd_audit_snapshot(raw: Vec<String>) {
    let usage = |error: Value| -> ! {
        eprintln!("{error}");
        std::process::exit(2)
    };
    let (wal, req) = match cli_args(raw) {
        Ok(args) => args,
        Err(error) => usage(error),
    };
    let path = Path::new(&wal);
    if !path.is_file() {
        usage(snapshot_error_json("WAL_VERIFICATION_FAILED", "journal file unavailable"));
    }
    let out = response(read_snapshot_from_wal(path, &req));
    println!("{out}");
    if out["status"] == "error" {
        std::process::exit(1);
    }
}
