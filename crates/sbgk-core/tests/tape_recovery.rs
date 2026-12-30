use sbgk_core::audit::tape::{blob_path, read_tape_events, TapeStore};
use sbgk_core::hash::{sha256, to_hex};
use std::{fs, io::Write, path::PathBuf};
struct Dir(PathBuf);
impl Dir {
    fn start(tag: &str) -> Self {
        Self::with_scribe(tag, None)
    }
    fn with_scribe(tag: &str, key: Option<&str>) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tape-recovery-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let mut t = TapeStore::open_or_create(&dir, "r").unwrap();
        t.bind(&"a".repeat(64), key).unwrap();
        Self(dir)
    }
    fn bytes(&self) -> Vec<u8> {
        fs::read(self.0.join("tape.jsonl")).unwrap()
    }
    fn tail(&self, b: &[u8]) {
        fs::OpenOptions::new().append(true).open(self.0.join("tape.jsonl")).unwrap().write_all(b).unwrap();
    }
    fn restart(&self) -> TapeStore {
        TapeStore::open_or_create(&self.0, "r").unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn refused_bridge_restart_leaves_an_interrupted_append_untouched() {
    use sbgk_core::audit::sign::NoteSigner;
    let key = NoteSigner::generate("scribe").unwrap().verifier().text();
    let other = NoteSigner::generate("different").unwrap().verifier().text();
    let d = Dir::with_scribe("refused", Some(&key));
    let mut t = d.restart();
    t.append("actor", "client_to_server", "request", Some("ping"), serde_json::json!(7), b"request").unwrap();
    drop(t);
    d.tail(b"partial");
    let blob = blob_path(&d.0, 2);
    fs::write(&blob, b"orphan").unwrap();
    let before = d.bytes();
    for (candidate, mode, reason) in [(Some(other.as_str()), true, "INVALID_SCRIBE_SIGNATURE"), (Some(key.as_str()), false, "incomplete request")] {
        let err = TapeStore::open_for_bridge(&d.0, "r", candidate, mode).err().unwrap();
        assert!(err.message.contains(reason), "{}", err.message);
        assert_eq!(before, d.bytes());
        assert_eq!(fs::read(&blob).unwrap(), b"orphan");
        assert!(!d.0.join("quarantine").exists());
    }
    let mut t = TapeStore::open_for_bridge(&d.0, "r", Some(&key), true).unwrap();
    t.bind_for_bridge(&"a".repeat(64), Some(&key), true).unwrap();
    assert_eq!(t.len(), 3);
    let bytes = d.bytes();
    let rec: serde_json::Value = serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap().rsplit(|&b| b == b'\n').next().unwrap()).unwrap();
    assert_eq!(rec["body"]["meta"]["detail"], "unclean_restart_recovery");
    assert_eq!(fs::read(d.0.join("quarantine").join(format!("2.uncommitted-{}.blob", to_hex(&sha256(b"orphan"))))).unwrap(), b"orphan");
}
#[test]
fn two_crashes_keep_both_buffers_and_the_exact_non_utf8_tail() {
    let d = Dir::start("double");
    let genesis = d.bytes();
    let tail = b"{\"body\":\xf0\x90";
    let blob = blob_path(&d.0, 1);
    for content in [b"Alpha".as_slice(), b"Beta", b"", b"Alpha"] {
        fs::write(&blob, content).unwrap();
        d.tail(tail);
        assert!(read_tape_events(&d.0.join("tape.jsonl")).is_err());
        assert_eq!(d.restart().len(), 1);
        assert_eq!(d.bytes(), genesis);
        assert!(!blob.exists());
    }
    let q = d.0.join("quarantine");
    for content in [b"Alpha".as_slice(), b"Beta", b""] {
        assert_eq!(fs::read(q.join(format!("1.uncommitted-{}.blob", to_hex(&sha256(content))))).unwrap(), content);
    }
    assert_eq!(fs::read(q.join(format!("tail-seq1-{}.part", to_hex(&sha256(tail))))).unwrap(), tail);
    let mut t = d.restart();
    t.append("actor", "client_to_server", "message", None, serde_json::Value::Null, b"active").unwrap();
    assert_eq!(fs::read(&blob).unwrap(), b"active");
    drop(t);
    assert_eq!(d.restart().len(), 2);
}
#[test]
fn corrupted_committed_bytes_stop_before_recovery_and_missing_is_allowed() {
    let d = Dir::start("corrupt");
    let blob = blob_path(&d.0, 0);
    fs::write(&blob, b"changed").unwrap();
    d.tail(b"fragment");
    let before = d.bytes();
    let err = TapeStore::open_or_create(&d.0, "r").err().unwrap();
    assert!(err.message.contains("COMMITTED_BLOB_CORRUPTION"));
    assert_eq!(d.bytes(), before);
    fs::remove_file(blob).unwrap();
    assert_eq!(d.restart().len(), 1);
}
#[test]
fn completed_invalid_event_never_truncated() {
    let d = Dir::start("committed");
    d.tail(b"{bad}\ntrailing");
    let bytes = d.bytes();
    assert!(TapeStore::open_or_create(&d.0, "r").is_err());
    assert_eq!(bytes, d.bytes());
    assert!(!d.0.join("quarantine").exists());
}
#[test]
fn never_clobber_a_nonmatching_quarantine_file() {
    let d = Dir::start("already");
    let blob = blob_path(&d.0, 1);
    fs::write(&blob, b"Alpha").unwrap();
    let q = d.0.join("quarantine");
    fs::create_dir(&q).unwrap();
    let existing = q.join(format!("1.uncommitted-{}.blob", to_hex(&sha256(b"Alpha"))));
    fs::write(&existing, b"Beta").unwrap();
    assert!(TapeStore::open_or_create(&d.0, "r").is_err());
    assert_eq!(fs::read(existing).unwrap(), b"Beta");
    assert_eq!(fs::read(blob).unwrap(), b"Alpha");
}
