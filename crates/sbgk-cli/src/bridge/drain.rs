//! Only the event loop owns the journal writer. Reader threads never terminate
//! the process or perform writes as part of notification handling.
use super::*;
use std::sync::atomic::{AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn on_signal(sig: i32) {
    SIGNAL.store(128 + sig, Ordering::SeqCst);
}
#[cfg(windows)]
extern "system" fn on_control(kind: u32) -> i32 {
    let code = match kind {
        0 | 1 => 130,
        2 => 143,
        _ => return 0,
    };
    SIGNAL.store(code, Ordering::SeqCst);
    if kind == 2 {
        // Windows will terminate a console on return from CTRL_CLOSE_EVENT.
        // Leave the main thread a bounded opportunity to finish its drain.
        std::thread::sleep(Duration::from_secs(3));
    }
    1
}

pub(super) fn install() -> Result<(), String> {
    #[cfg(unix)]
    {
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        for sig in [2, 15] {
            // SAFETY: POSIX SIGINT/SIGTERM, a permanent C handler that stores
            // only an atomic integer. No allocation or I/O in signal context.
            if unsafe { signal(sig, on_signal as *const () as usize) } == usize::MAX {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "Kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
        }
        // SAFETY: the callback uses the documented console-handler ABI and
        // lives for the entire bridge process.
        if unsafe { SetConsoleCtrlHandler(on_control, 1) } == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(6) {
                return Err(e.to_string());
            }
        }
    }
    Ok(())
}
pub(super) fn signal_code() -> i32 {
    SIGNAL.load(Ordering::SeqCst)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Drain {
    Eof,
    Pipe,
    Transport,
    UpstreamEof,
    Timeout,
    Signal(i32),
}
impl Drain {
    pub(super) fn code(self) -> i32 {
        match self {
            Self::Eof => 0,
            Self::Signal(code) => code,
            _ => 74,
        }
    }
    pub(super) fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Eof => ("bridge_shutdown", "stdin_eof"),
            Self::Pipe => ("transport_error", "client_broken_pipe"),
            Self::Transport => ("transport_error", "upstream_io_error"),
            Self::UpstreamEof => ("upstream_eof", "upstream_eof"),
            Self::Timeout => ("upstream_timeout", "upstream_timeout"),
            Self::Signal(_) => ("bridge_shutdown", "signal"),
        }
    }
}
pub(super) enum Event {
    Input(String),
    Output(String),
    Eof,
    Disconnected,
    Failed(&'static str, std::io::Error),
}
pub(super) fn inputs(stream: TcpStream) -> std::sync::mpsc::Receiver<Event> {
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let upstream = tx.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            match line {
                Ok(line) => {
                    if upstream.send(Event::Output(line)).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = upstream.send(Event::Failed("upstream", error));
                    return;
                }
            }
        }
        let _ = upstream.send(Event::Disconnected);
    });
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            match line {
                Ok(line) => {
                    if tx.send(Event::Input(line)).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send(Event::Failed("stdin", error));
                    return;
                }
            }
        }
        let _ = tx.send(Event::Eof);
    });
    rx
}

fn persist(dir: &Path, head: &Value) -> Result<(), String> {
    let destination = dir.join("pending_tape_head.json");
    let mut tmp =
        dir.join(format!(".head-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()));
    tmp.set_extension("tmp");
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(to_jcs(head).as_bytes()).and_then(|()| file.sync_all()).map_err(|e| e.to_string())?;
    drop(file);
    if destination.try_exists().map_err(|e| e.to_string())? {
        return Err("another head is still pending".into());
    }
    std::fs::rename(tmp, destination).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    std::fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
    Ok(())
}
impl ScribeRuntime {
    pub(super) fn resend_pending(&mut self) -> Result<(), String> {
        let file = self.tape.dir().join("pending_tape_head.json");
        let bytes = match std::fs::read(&file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let frame: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let anchor = &frame["anchor"];
        let size = anchor["tape_size"].as_u64().ok_or("pending head size")? as usize;
        let prev = anchor["prev_tape_size"].as_u64().ok_or("pending prefix size")? as usize;
        if size > self.tape.len() || prev >= size || anchor["genesis_hash"] != self.genesis_hash {
            return Err("pending head does not match the tape".into());
        }
        let hashes = self.tape.event_hashes();
        let root = sbgk_core::audit::trees::log_root(&hashes[..size]);
        let old = if prev == 0 { ZERO_HASH } else { sbgk_core::audit::trees::log_root(&hashes[..prev]) };
        let key = self.signer.as_ref().ok_or("pending head needs a scribe")?.verifier().text();
        let run = &self.tape.events()[0].run_id;
        let checked = sbgk_core::audit::tape::verify_tape_head(anchor, frame["scribe_sig"].as_str().ok_or("pending note")?, run, &[key], prev, &old)
            .map_err(|e| e.message)?;
        if checked != (size, root) {
            return Err("pending tape root differs".into());
        }
        if self.anchored_size == prev && self.anchored_root == old {
            let ack = self.audit.as_mut().ok_or("pending head needs a journal")?.call_tool("audit_append_tape_head", frame)?;
            if ack["tape_root"] != sbgk_core::hash::to_hex(&root) {
                return Err("unconfirmed pending tape root".into());
            }
            self.anchored_size = size;
            self.anchored_root = root;
        } else if self.anchored_size != size || self.anchored_root != root {
            return Err("incompatible anchored prefix".into());
        }
        std::fs::remove_file(file).map_err(|e| e.to_string())
    }
    pub(super) fn finish(&mut self, why: Drain, client_eof: bool) -> Result<(), String> {
        let (reason, detail) = why.labels();
        let closed = self.tape.drain_pending(reason, detail).map_err(|e| e.message)?;
        let (Some(signer), Some(mut client)) = (&self.signer, self.audit.take()) else { return Ok(()) };
        if self.anchored_size < self.tape.len() {
            let run = &self.tape.events()[0].run_id;
            let (anchor, sig) =
                build_tape_head(run, "scribe", signer, &self.genesis_hash, &self.tape, self.anchored_size, &self.anchored_root).map_err(|e| e.message)?;
            let expected = anchor["tape_root"].clone();
            let head = json!({"anchor":anchor,"scribe_sig":sig});
            let msg = head.clone();
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                if let Ok(v) = client.call_tool("audit_append_tape_head", msg) {
                    if v["tape_root"] == expected {
                        let _ = tx.send(client);
                    }
                }
            });
            if let Ok(returned) = rx.recv_timeout(Duration::from_millis(500)) {
                self.audit = Some(returned);
                self.anchored_size = self.tape.len();
                self.anchored_root = sbgk_core::hash::from_hex(anchor["tape_root"].as_str().unwrap()).unwrap();
            } else {
                persist(self.tape.dir(), &head)?;
                if why == Drain::Eof {
                    return Err("final anchor pending delivery".into());
                }
                return Ok(());
            }
        } else {
            self.audit = Some(client)
        }
        // ST04: when the peer closes during the client's final drain, retain
        // proof of the missing reply even though delivery itself failed.
        if client_eof && matches!(why, Drain::UpstreamEof | Drain::Transport) {
            for (request, answer) in closed {
                if let Some(p) = self.pending.values().find(|p| p.req_seq == request && p.excerpt_trigger).cloned() {
                    self.commit_excerpt(&p, answer)?;
                }
            }
        }
        Ok(())
    }
}
