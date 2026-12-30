//! Rules 6 receipts for external excerpts. The ordered projection identifies opaque
//! leaves by ordinal. Quote locators are descriptive only, never proof of text.
use super::super::{persistence::JournalScan, tape};
use super::*;

fn invalid() -> KernelError {
    refuse("inclusion", "inconsistent sealed inclusion receipt")
}
fn ensure(ok: bool) -> KResult<()> {
    if ok {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn num(x: &Value) -> KResult<usize> {
    number(x, "inclusion")
}
fn digest(x: &Value) -> KResult<Hash> {
    hash(x, "inclusion")
}
fn list(x: &Value) -> KResult<&Vec<Value>> {
    x.as_array().ok_or_else(invalid)
}
fn string(x: &Value) -> KResult<&str> {
    x.as_str().ok_or_else(invalid)
}
fn shape(x: &Value, fields: &[&str]) -> KResult<()> {
    object(x, "inclusion", fields, &[]).map(|_| ())
}

pub(super) fn withdrawn() -> KernelError {
    refuse("self_contained", "the quote was withdrawn").expected(json!({"proof_code":"PROOF_QUOTE_WITHDRAWN"}))
}

pub(super) fn missing(dir: &Path, proof: &Value) -> KResult<Vec<u64>> {
    if !dir.join("tape.jsonl").is_file() {
        return Err(refuse("self_contained", "expected the local tape directory"));
    }
    let mut missing = Vec::new();
    for e in list(&proof["events"])? {
        let seq = e["body"]["tape_seq"].as_u64().ok_or_else(invalid)?;
        match tape::blob_path(dir, seq).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(seq),
            Ok(m) if m.is_file() => {}
            _ => return Err(refuse("self_contained", "cannot inspect local excerpt")),
        }
    }
    Ok(missing)
}

pub(super) fn attach(
    proof: &mut Value,
    records: &[(usize, Value)],
    scan: &JournalScan,
    leaves: &[Vec<Hash>],
    deps: Vec<Value>,
    dir: Option<&Path>,
) -> KResult<()> {
    let mut quotes = Vec::new();
    let mut docs = BTreeSet::new();
    for (_, r) in records {
        if r["kind"] != "observe" {
            continue;
        }
        let doc = string(&r["doc_id"])?;
        let quote = string(&r["quote"])?;
        if doc.starts_with("tape:") {
            docs.insert(doc);
        }
        quotes.push(json!({"id":r["id"],"doc_id":doc,"span":r["evidence"]["span"],"quote_sha256":to_hex(&sha256(quote.as_bytes()))}));
    }
    ensure(!quotes.is_empty())?;
    // Commitments for *all* frames tie record order to the signed status rows
    // without disclosing any unrelated frame body or an observation's text.
    let mut index = Vec::new();
    let mut bodies = Map::new();
    let mut absent = false;
    for (k, hashes) in leaves.iter().enumerate() {
        let f = scan.payloads.get(k);
        index.push(json!([to_hex(&body_hash(&f)), hexes(hashes)]));
        let op = &f["command"];
        if docs.is_empty() || f["outcome"]["kind"] != "value" {
            continue;
        }
        if op["kind"] == "put_document" && op["doc_id"].as_str().is_some_and(|id| docs.contains(id)) {
            // A tape with inline bytes cannot supply a redacted external frame.
            ensure(op.get("text").is_none())?;
            if let Some(d) = dir {
                absent |= !missing(d, &op["tape_proof"])?.is_empty();
            }
        } else if op["kind"] != "tape_head" {
            continue;
        }
        bodies.insert(k.to_string(), f);
    }
    proof["inclusion"] = json!({"index":index,"tape_frames":bodies,"quotes":quotes,"dependencies":deps});
    proof["bytes_mode"] = json!(if absent { "absent_scrubbed" } else { "absent_from_bundle" });
    let rows = list(&proof["status"])?;
    let target = rows.iter().find(|r| r[0] == proof["target"]).ok_or_else(invalid)?;
    proof["support_status"] = json!(if target[2] == true { "standing" } else { "withdrawn" });
    Ok(())
}

type Roots = BTreeMap<usize, (Hash, usize)>;

pub(super) fn check(proof: &Value, seal: &Value, roots: &Roots) -> KResult<BTreeMap<String, bool>> {
    ensure(proof["mode"] == "inclusion" && matches!(proof["bytes_mode"].as_str(), Some("absent_scrubbed" | "absent_from_bundle")))?;
    let inc = &proof["inclusion"];
    shape(inc, &["index", "tape_frames", "quotes", "dependencies"])?;
    for (name, value, domain) in
        [("status", &proof["status"], b"R2R-PROJ-STATUS/2\0".as_slice()), ("dependencies", &inc["dependencies"], b"R2R-PROJ-DEPS/2\0".as_slice())]
    {
        ensure(sha256_parts(&[domain, to_jcs(value).as_bytes()]) == digest(&seal["projections"][name])?)?;
    }
    let status = list(&proof["status"])?;
    let target = string(&proof["target"])?;
    digest(&proof["target"])?;
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for pair in list(&inc["dependencies"])? {
        edges.entry(string(&pair[0])?).or_default().push(string(&pair[1])?);
    }
    let mut need = BTreeSet::new();
    let mut stack = vec![target];
    while let Some(id) = stack.pop() {
        if need.insert(id) {
            if let Some(more) = edges.get(id) {
                stack.extend(more);
            }
        }
    }
    let index = list(&inc["index"])?;
    ensure(index.len() == num(&seal["log_size"])?)?;
    let mut heads = Vec::new();
    let mut prev = ZERO_HASH;
    let mut offsets = Vec::new();
    let mut count = 0;
    for (k, row) in index.iter().enumerate() {
        ensure(list(row)?.len() == 2)?;
        let leaves = path(&row[1], "leaves")?;
        let root = trees::records_root(&leaves);
        let hdr = header_v3(k as u64, &prev, &digest(&row[0])?, &root);
        prev = header_hash(&hdr);
        heads.push(prev);
        offsets.push(count);
        count += leaves.len();
        if let Some(pair) = roots.get(&k) {
            ensure(*pair == (root, leaves.len()) && proof["frames"][k.to_string()]["header"] == hdr)?;
        }
    }
    ensure(count == status.len() && prev == digest(&seal["wal_head"])? && trees::log_root(&heads) == digest(&seal["log_root"])?)?;
    let mut standing = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut observations = HashMap::new();
    for r in list(&proof["records"])? {
        shape(r, &["id", "frame", "index", "path", "leaf_hash"])?;
        let (k, j, id) = (num(&r["frame"])?, num(&r["index"])?, string(&r["id"])?);
        let (root, len) = roots.get(&k).ok_or_else(invalid)?;
        ensure(
            need.remove(id)
                && j < *len
                && index[k][1][j] == r["leaf_hash"]
                && trees::verify_records_path(&digest(&r["leaf_hash"])?, j, *len, &path(&r["path"], "path")?, root),
        )?;
        let row = &status[offsets[k] + j];
        ensure(row[0] == id && row[1] != "hypothesis")?;
        if row[1] == "observe" {
            observations.insert(id, k);
        }
        used.insert(k);
        standing.insert(id.to_string(), row[2].as_bool().ok_or_else(invalid)?);
    }
    ensure(need.is_empty() && roots.len() == used.len())?;
    ensure(proof["support_status"] == if *standing.get(target).ok_or_else(invalid)? { "standing" } else { "withdrawn" })?;
    let has_tape = check_excerpts(inc, string(&seal["run_id"])?, heads.first().ok_or_else(invalid)?, &observations)?;
    ensure(has_tape || proof["bytes_mode"] == "absent_from_bundle")?;
    Ok(standing)
}

fn check_excerpts(inc: &Value, run: &str, genesis: &Hash, observations: &HashMap<&str, usize>) -> KResult<bool> {
    let bodies = inc["tape_frames"].as_object().ok_or_else(invalid)?;
    let mut anchors = BTreeMap::new();
    let mut docs = BTreeMap::new();
    let (mut size, mut root) = (0, ZERO_HASH);
    let mut seen = 0;
    for (k, row) in list(&inc["index"])?.iter().enumerate() {
        let Some(body) = bodies.get(&k.to_string()) else { continue };
        seen += 1;
        shape(body, &BODY_KEYS)?;
        ensure(k > 0 && body_hash(body) == digest(&row[0])? && body["outcome"]["kind"] == "value")?;
        let cmd = &body["command"];
        let result = &body["outcome"]["result"];
        match string(&cmd["kind"])? {
            "tape_head" => {
                shape(cmd, &["kind", "anchor", "scribe_sig"])?;
                let a = &cmd["anchor"];
                ensure(digest(&a["genesis_hash"])? == *genesis)?;
                // The sealed frame authenticates the signer's public key. No
                // claims about an external pin or the operator's local files.
                let key = tape::normalize_scribe_pubkey(string(&a["scribe_pubkey"])?)?;
                (size, root) = tape::verify_tape_head(a, string(&cmd["scribe_sig"])?, run, &[key], size, &root)?;
                ensure(result == &json!({"tape_size":size,"tape_root":to_hex(&root)}))?;
                anchors.insert(size, root);
            }
            "put_document" => {
                shape(cmd, &["kind", "doc_id", "tape_proof", "chunks", "chunk_starts", "raw_sha256", "size_bytes", "document_version"])?;
                let pair = tape::verify_tape_proof(&cmd["tape_proof"], run, |sz| anchors.get(&sz).copied(), None)?;
                let [req, res] = pair.as_slice() else { return Err(invalid()) };
                let id = string(&cmd["doc_id"])?;
                let version = crate::arena::version_id_of(&path(&cmd["chunks"], "chunks")?);
                ensure(
                    id == format!("tape:{run}:{}-{}", req.tape_seq, res.tape_seq)
                        && digest(&cmd["document_version"])? == version
                        && result == &json!({"document_version":to_hex(&version)})
                        && docs.insert(id, (k, num(&cmd["size_bytes"])?)).is_none(),
                )?;
            }
            _ => return Err(invalid()),
        }
    }
    ensure(seen == bodies.len() && (!docs.is_empty() || bodies.is_empty()))?;
    let mut used = BTreeSet::new();
    let mut records = BTreeSet::new();
    for q in list(&inc["quotes"])? {
        shape(q, &["id", "doc_id", "quote_sha256", "span"])?;
        digest(&q["quote_sha256"])?;
        let (id, doc) = (string(&q["id"])?, string(&q["doc_id"])?);
        let frame = *observations.get(id).ok_or_else(invalid)?;
        let span = list(&q["span"])?;
        ensure(!doc.is_empty() && records.insert(id) && span.len() == 2 && num(&span[0])? < num(&span[1])?)?;
        if doc.starts_with("tape:") {
            let &(k, n) = docs.get(doc).ok_or_else(invalid)?;
            ensure(k < frame && num(&span[1])? <= n)?;
            used.insert(doc);
        }
    }
    ensure(!records.is_empty() && records.len() == observations.len() && used.len() == docs.len())?;
    Ok(!docs.is_empty())
}
