//! Startup repair under the tape writer lock. Read-only inspection never repairs.
use super::{bad, blob_path, sha256, to_hex, KResult, TapeEvent};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path; // File::sync_all is available for files only here.
    Ok(())
}

fn regular(path: &Path) -> io::Result<()> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("non-file tape entry"));
    }
    Ok(())
}
fn plain_dir(path: &Path) -> io::Result<()> {
    if !path.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("expected a directory"));
    }
    Ok(())
}
fn preserve(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let q = dir.join("quarantine");
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        let mut b = builder;
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b
    };
    match builder.create(&q) {
        Ok(()) => sync_dir(dir)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => plain_dir(&q)?,
        Err(e) => return Err(e),
    }
    let dst = q.join(name);
    match dst.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut suffix = 0u64;
            let (temp, mut file) = loop {
                let temp = q.join(format!(".tmp-{name}-{}-{suffix}", std::process::id()));
                match OpenOptions::new().write(true).create_new(true).open(&temp) {
                    Ok(file) => break (temp, file),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => suffix += 1,
                    Err(e) => return Err(e),
                }
            };
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            // Publish without replacing an existing entry, even on a duplicate recovery.
            fs::hard_link(&temp, &dst)?;
            fs::remove_file(&temp)?;
        }
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    sync_dir(&q)?;
    regular(&dst)?;
    if sha256(&fs::read(&dst)?) != sha256(data) {
        return Err(io::Error::other("quarantine digest differs"));
    }
    Ok(())
}
fn quarantine(dir: &Path, seq: u64, path: &Path) -> io::Result<()> {
    let bytes = fs::read(path)?;
    preserve(dir, &format!("{seq}.uncommitted-{}.blob", to_hex(&sha256(&bytes))), &bytes)?;
    regular(path)?;
    if fs::read(path)? != bytes {
        return Err(io::Error::other("uncommitted blob changed"));
    }
    fs::remove_file(path)?;
    sync_dir(path.parent().unwrap())
}
fn inspect(dir: &Path, events: &[TapeEvent]) -> io::Result<Vec<(u64, std::path::PathBuf)>> {
    let root = dir.join("blobs");
    plain_dir(&root)?;
    let mut pending = vec![];
    for shard in fs::read_dir(&root)? {
        let shard = shard?.path();
        plain_dir(&shard)?;
        for entry in fs::read_dir(&shard)? {
            let path = entry?.path();
            if path.extension() != Some("blob".as_ref()) {
                continue;
            }
            regular(&path)?;
            let seq = path.file_stem().and_then(|s| s.to_str()?.parse::<u64>().ok()).ok_or_else(|| io::Error::other("bad blob name"))?;
            if blob_path(dir, seq) != path {
                return Err(io::Error::other("wrong blob shard"));
            }
            if seq < events.len() as u64 {
                if !events[seq as usize].blob_matches(dir) {
                    return Err(io::Error::other(format!("COMMITTED_BLOB_CORRUPTION: TAPE_BLOB_HASH_MISMATCH at {seq}")));
                }
            } else {
                pending.push((seq, path));
            }
        }
    }
    Ok(pending)
}
pub(super) fn reconcile(dir: &Path, events: &[TapeEvent], tail: &[u8], committed_bytes: u64) -> KResult<()> {
    let fault = |e: io::Error| bad("tape_recovery", e.to_string());
    // Check every retained committed payload before modifying any file. A scrubbed
    // payload may intentionally be absent. It must never be recreated from history.
    let mut pending = inspect(dir, events).map_err(fault)?;
    if !tail.is_empty() {
        let name = format!("tail-seq{}-{}.part", events.len(), to_hex(&sha256(tail)));
        preserve(dir, &name, tail).map_err(fault)?;
        let mut file = OpenOptions::new().read(true).write(true).open(dir.join("tape.jsonl")).map_err(fault)?;
        if file.metadata().map_err(fault)?.len() != committed_bytes + tail.len() as u64 {
            return Err(bad("tape_jsonl", "tape changed during recovery"));
        }
        file.seek(SeekFrom::Start(committed_bytes)).map_err(fault)?;
        let mut current = vec![0; tail.len()];
        file.read_exact(&mut current).map_err(fault)?;
        if current != tail {
            return Err(bad("tape_jsonl", "incomplete suffix changed during recovery"));
        }
        file.set_len(committed_bytes).and_then(|()| file.sync_all()).map_err(fault)?;
    }
    pending.sort_unstable();
    for (seq, path) in pending {
        quarantine(dir, seq, &path).map_err(fault)?;
    }
    Ok(())
}
