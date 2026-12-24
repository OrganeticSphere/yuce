//! Withdrawn text and the hints of a refused quote. When a quote is refused the dispatcher may show bytes of the task's section
//! to be copied and sent again: the shortest unique extension of an ambiguous quote, the bytes that differ from the quote
//! only in spacing, the whole clause of a quote cut from it, the lead of a negation cut off. None of these says bytes the
//! owner withdrew: the refusal stands, the hint in words stays, and the bytes are left out or shown as a mark.

use sbgk_core::audit::directives::unstored_problems;
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::Scope;
use sbgk_core::hash::sha256;
use serde_json::{json, Value};
use std::path::PathBuf;

const DOC: &str = "d";

struct Wal(PathBuf);

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn run(tag: &str, text: &str) -> (Wal, AuditState) {
    static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let wal = Wal(std::env::temp_dir().join(format!("r2r_withdrawn_hints_{tag}_{}_{nanos}_{n}.wal", std::process::id())));
    let s = AuditState::create(&wal.0, &AuditOntology::base(), &[(DOC.into(), text.as_bytes().to_vec())], "hints", sha256(b"hints")).unwrap();
    (wal, s)
}

/// What the dispatcher says of an observe line with this quote, in a task over `ranges` of the document (all of it when empty).
fn problem(s: &AuditState, quote: &str, ranges: Vec<(String, usize, usize)>) -> Value {
    let scope = Scope { docs: vec![DOC.into()], topic: None, ranges };
    let line = json!({"kind": "observe", "local_id": "o", "doc_id": DOC, "exact_quote": quote, "terms": []});
    let p = unstored_problems(s, &scope, &Default::default(), &[], std::slice::from_ref(&line), &[(0, line.clone())]);
    assert_eq!(p.len(), 1, "{p:?}");
    p[0].clone()
}

#[test]
fn the_extension_of_an_ambiguous_quote_is_the_shortest_one_of_standing_bytes() {
    let text = "# A\nAlpha gate holds. The valve is open at noon.\n# B\nBeta gate fails. The valve is open at night.\n";
    let first = vec![(DOC.to_string(), 0, text.find("# B").unwrap())];
    let (_wal, mut s) = run("extension", text);
    // before any withdrawal: one word to the left is the shortest unique extension
    let p = problem(&s, "The valve is open", first.clone());
    assert_eq!(p["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "{p}");
    assert_eq!(p["exact_bytes_in_section"], "holds. The valve is open");
    s.withdraw_text("owner", DOC, "Alpha gate holds.").unwrap();
    let p = problem(&s, "The valve is open", first);
    assert_eq!(p["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "the refusal stands: {p}");
    assert!(p["hint"].is_string(), "and so does the hint in words: {p}");
    assert_eq!(p["exact_bytes_in_section"], "The valve is open at noon.", "the shortest extension that says no withdrawn byte: {p}");
    let at = text.find("The valve is open at noon.").unwrap();
    assert_eq!(p["suggested_span"], json!({"doc_id": DOC, "start_byte": at, "end_byte": at + "The valve is open at noon.".len()}));
}

#[test]
fn an_ambiguous_quote_with_no_extension_of_standing_bytes_gets_none() {
    // both neighbours of the quote in the task's section are withdrawn
    let text = "# A\nAlpha gate holds. The valve is open at noon.\n# B\nBeta gate fails. The valve is open at night.\n";
    let first = vec![(DOC.to_string(), 0, text.find("# B").unwrap())];
    let (_wal, mut s) = run("none", text);
    s.withdraw_text("owner", DOC, "# A\nAlpha gate holds.").unwrap();
    s.withdraw_text("owner", DOC, "at noon.").unwrap();
    let p = problem(&s, "The valve is open", first);
    assert_eq!(p["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "{p}");
    assert!(p.get("exact_bytes_in_section").is_none() && p.get("suggested_span").is_none(), "{p}");
}

#[test]
fn the_bytes_of_a_quote_that_differs_in_spacing_are_not_shown_where_they_are_withdrawn() {
    let text = "# A\nThe red\nvalve stays shut in winter.\nThe pump runs at night.\n";
    let (_wal, mut s) = run("spacing", text);
    let p = problem(&s, "red valve stays shut", Vec::new());
    assert_eq!(p["error"]["code"], "QUOTE_NOT_FOUND_IN_BYTES", "{p}");
    assert_eq!(p["exact_bytes_in_section"], "red\nvalve stays shut");
    s.withdraw_text("owner", DOC, "The red\nvalve stays shut in winter.").unwrap();
    let p = problem(&s, "red valve stays shut", Vec::new());
    assert_eq!(p["error"]["code"], "QUOTE_NOT_FOUND_IN_BYTES", "the refusal stands: {p}");
    assert!(p.get("exact_bytes_in_section").is_none() && p.get("suggested_span").is_none(), "{p}");
}

#[test]
fn a_negation_cut_off_is_refused_as_before_and_its_withdrawn_lead_is_a_mark() {
    let text = "# A\n\nThe pump does not start when the valve is shut.\nThe log is kept.\n";
    let (_wal, mut s) = run("clause", text);
    let quote = "start when the valve is shut.";
    let p = problem(&s, quote, Vec::new());
    assert_eq!(p["negation_before"], "The pump does not", "{p}");
    assert_eq!(p["exact_bytes_in_section"], "The pump does not start when the valve is shut.");
    // rules 5: one occurrence of a phrase is withdrawn, the rest of its sentence stands
    s.withdraw_text_at("owner", DOC, "The pump does not", text.find("The pump does not").unwrap()).unwrap();
    let p = problem(&s, quote, Vec::new());
    assert_eq!(p["negation_before"], "[withdrawn: 17 bytes]", "the line is refused by the same rule, its lead not said: {p}");
    assert!(p.get("exact_bytes_in_section").is_none() && p.get("suggested_span").is_none(), "{p}");
    assert!(!p.to_string().contains("does not"), "{p}");
}
