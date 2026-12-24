//! Withdrawn text and the builder's requests. A second reading (`reread_gap`, with its control reading) and a coverage check
//! (`check_coverage`) hand a reader sections of a report. What the owner withdrew reaches no reader through them: not as the
//! bytes of a section, not as a focus term, not as a record that fell with the withdrawal. Under any rules of the journal:
//! these are choices of the dispatcher, and the journal replays none of them.

use sbgk_core::audit::builder::{Builder, BuilderConfig};
use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, ResearchQuestion, TaskKind};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, RecordKind, Scope};
use serde_json::{json, Value};
use std::path::PathBuf;

const PLAN: &str = "plan.md";
const SECTION_BYTES: usize = 300;

const KEEP: &str = "The dose is 5 mg daily for adults in the first study arm of the trial.";
const GONE: &str = "The interim code of the blinded arm is ZX-41 and it is used at site nine only.";
const ALSO: &str = "Tablets carry a printed code and are taken with food in the morning hours.";
const STORE: &str = "Keep the tablets below 25 degrees in a dry place away from direct sunlight.";
const NOTE: &str = "A second note says the humidity of the storage room stays under sixty percent.";
/// What a reader wrote of `GONE` in its own words: the claim falls with the withdrawal.
const RETOLD: &str = "The blinded arm is labelled zx-forty-one at site nine.";

/// Two sections, each too long to be packed with the other.
fn plan() -> String {
    format!("## Dosing\n\n{KEEP}\n\n{GONE}\n\n{ALSO}\n\n## Storage\n\n{STORE}\n\n{NOTE}\n\n")
}

/// The text of the second section, without the blank line that ends it.
fn storage() -> String {
    format!("## Storage\n\n{STORE}\n\n{NOTE}")
}

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_reread_withdrawn_{tag}_{}_{nanos}_{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Folder, rules: Option<&str>, docs: &[(&str, String)]) -> AuditState {
    let docs = docs.iter().map(|(id, text)| (id.to_string(), text.as_bytes().to_vec())).collect();
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "reread-withdrawn", docs).unwrap();
    if let Some(rules) = rules {
        s.set_rules_version(rules).unwrap();
    }
    s.start_journal(&dir.0.join("run.wal"), &GenesisSpec::default()).unwrap();
    s
}

fn dispatcher(about: &[&str]) -> Dispatcher {
    let q = ResearchQuestion { id: "RQ1".into(), text: "What is said?".into(), about: about.iter().map(|t| t.to_string()).collect(), ..Default::default() };
    Dispatcher::new(DispatchConfig { section_bytes: SECTION_BYTES, max_requests: 20, relation_lines: false, ..Default::default() }, vec![q])
}

/// Every section read once by `w1`: the first section of the plan gets a quote and a claim for `KEEP` and for `GONE`, any other
/// section an empty answer. Returns the short ids of the two claims.
fn read_all(d: &mut Dispatcher, s: &mut AuditState) -> (String, String) {
    loop {
        let t = d.acquire_for(s, "w1", true, None, Some(&[TaskKind::Extend]), 0);
        if t["kind"] != "EXTEND" {
            break;
        }
        let p = t["local_id_prefix"].as_str().unwrap();
        let lines = if t["prompt"].as_str().unwrap().contains("## Dosing") {
            vec![
                json!({"kind": "observe", "local_id": format!("{p}o1"), "doc_id": PLAN, "exact_quote": KEEP, "terms": ["dose"]}),
                json!({"kind": "claim", "local_id": format!("{p}c1"), "text": "Adults take 5 mg daily.", "subject": "dose", "stance": "reported",
                       "based_on": [format!("{p}o1")]}),
                json!({"kind": "observe", "local_id": format!("{p}o2"), "doc_id": PLAN, "exact_quote": GONE, "terms": ["arm label"]}),
                json!({"kind": "claim", "local_id": format!("{p}c2"), "text": RETOLD, "subject": "arm label", "stance": "reported",
                       "based_on": [format!("{p}o2")]}),
            ]
        } else {
            vec![]
        };
        let r = d.submit(s, t["task_id"].as_str().unwrap(), "w1", &lines, 0);
        assert_eq!(r["status"], "COMMITTED", "{r}");
    }
    let claim = |text: &str| {
        let all = s.records_since(0);
        all.iter().find(|r| r.kind == RecordKind::Claim && r.text.as_deref() == Some(text)).expect("the first section was read").id.short()
    };
    (claim("Adults take 5 mg daily."), claim(RETOLD))
}

fn reread(local: &str, section: usize, focus: &[&str], basis: &str) -> (usize, Value) {
    (
        0,
        json!({"op": "request", "type": "reread_gap", "local_id": local, "doc_id": PLAN, "section": section, "focus": focus,
               "reason": "section_saturated", "based_on": [basis]}),
    )
}

/// The next request task for `w2`, by its key.
fn request_task(d: &mut Dispatcher, s: &AuditState, key: &str) -> String {
    let t = d.acquire_for(s, "w2", true, None, Some(&[TaskKind::Request]), 1);
    assert_eq!((t["kind"].as_str(), t["key"].as_str()), (Some("REQUEST"), Some(key)), "{t}");
    t["prompt"].as_str().unwrap().to_string()
}

fn mark(text: &str) -> String {
    format!("[withdrawn: {} bytes]", text.len())
}

#[test]
fn a_second_reading_and_its_control_show_withdrawn_bytes_as_marks_and_no_record_that_fell_with_them() {
    // the whole text under the rules 3, 4 and 5, and one named occurrence under the rules 5
    for (rules, pinned) in [(None, false), (None, true), (Some("r2r-audit-rules/4"), false), (Some("r2r-audit-rules/3"), false)] {
        let dir = Folder::new("marks");
        let mut s = run(&dir, rules, &[(PLAN, plan())]);
        let mut d = dispatcher(&["dose"]);
        let (kept, _) = read_all(&mut d, &mut s);
        if pinned {
            s.withdraw_text_at("owner", PLAN, GONE, plan().find(GONE).unwrap()).unwrap();
            s.withdraw_text_at("owner", PLAN, NOTE, plan().find(NOTE).unwrap()).unwrap();
        } else {
            s.withdraw_text("owner", PLAN, GONE).unwrap();
            s.withdraw_text("owner", PLAN, NOTE).unwrap();
        }
        let out = d.builder_requests(&mut s, "C9-9-0", &[reread("q1", 0, &["printed code"], &kept)]);
        assert_eq!(out[0]["status"], "accepted", "{rules:?}: {out:?}");

        let prompt = request_task(&mut d, &s, "request:1");
        assert!(prompt.contains("TASK REREAD") && prompt.contains("## Dosing"), "{prompt}");
        assert!(prompt.contains(KEEP) && prompt.contains(ALSO), "the standing text is shown as it is: {prompt}");
        assert!(prompt.contains("in particular about: printed code"), "{prompt}");
        assert!(!prompt.contains("ZX-41"), "{rules:?}: the withdrawn bytes are in the section shown: {prompt}");
        assert!(prompt.contains(&mark(GONE)) && prompt.contains("WITHDRAWN TEXT:"), "{rules:?}: {prompt}");
        assert!(prompt.contains("Adults take 5 mg daily."), "a standing claim of the section is shown: {prompt}");
        assert!(!prompt.contains("zx-forty-one"), "{rules:?}: a claim that fell with the withdrawal is shown as recorded: {prompt}");

        // the control reading of the same request: the kernel's own section, read by the same template
        let control = request_task(&mut d, &s, "control:1");
        assert!(control.contains("TASK REREAD") && control.contains(STORE), "{control}");
        assert!(!control.contains("humidity"), "{rules:?}: {control}");
        assert!(control.contains(&mark(NOTE)) && control.contains("WITHDRAWN TEXT:"), "{rules:?}: {control}");
    }
}

#[test]
fn a_second_reading_of_untouched_text_is_the_section_byte_for_byte_without_a_note() {
    let dir = Folder::new("plain");
    let mut s = run(&dir, None, &[(PLAN, plan())]);
    let mut d = dispatcher(&["dose"]);
    let (kept, _) = read_all(&mut d, &mut s);
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", &[reread("q1", 0, &["ZX-41"], &kept)])[0]["status"], "accepted");
    let prompt = request_task(&mut d, &s, "request:1");
    let section = &plan()[..plan().find("## Storage").unwrap()];
    assert!(prompt.contains("answer [].\nRESEARCH QUESTIONS:\n  RQ1: What is said?\nALREADY RECORDED FROM THIS SECTION"), "{prompt}");
    assert!(prompt.contains(&format!("\nSECTION doc_id=\"{PLAN}\" (bytes 0..{}):\n<<<\n{section}\n>>>", section.len())), "{prompt}");
    assert!(prompt.contains("in particular about: ZX-41") && prompt.contains(RETOLD), "{prompt}");
    assert!(!prompt.contains("WITHDRAWN TEXT") && !prompt.contains("[withdrawn:"), "{prompt}");
}

#[test]
fn a_focus_term_is_taken_only_from_the_standing_bytes_of_its_section() {
    let dir = Folder::new("focus");
    let mut s = run(&dir, None, &[(PLAN, plan())]);
    let mut d = dispatcher(&["dose"]);
    let (kept, _) = read_all(&mut d, &mut s);
    s.withdraw_text("owner", PLAN, GONE).unwrap();
    // a term of the withdrawn bytes only; a term that begins in them and ends in standing text
    for (i, term) in ["ZX-41", "site nine only.\n\nTablets"].into_iter().enumerate() {
        let out = d.builder_requests(&mut s, &format!("C{i}-{i}-0"), &[reread("q1", 0, &["dose", term], &kept)]);
        assert_eq!(out[0]["status"], "refused", "{term:?}: {out:?}");
        assert_eq!((out[0]["error"]["code"].as_str(), out[0]["error"]["field"].as_str()), (Some("BAD_FIELD"), Some("focus")), "{out:?}");
        assert!(!out[0]["error"]["message"].as_str().unwrap().contains(term), "the refusal does not repeat withdrawn text: {out:?}");
    }
    // "code" stands in another sentence of the section: the term is taken, and said to the reader
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", &[reread("q1", 0, &["code"], &kept)])[0]["status"], "accepted");
    let prompt = request_task(&mut d, &s, "request:1");
    assert!(prompt.contains("in particular about: code") && !prompt.contains("ZX-41"), "{prompt}");
}

#[test]
fn a_second_reading_of_a_section_withdrawn_whole_is_refused_and_no_control_reading_takes_one() {
    let dir = Folder::new("whole");
    let mut s = run(&dir, None, &[(PLAN, plan())]);
    let mut d = dispatcher(&["dose"]);
    let (kept, _) = read_all(&mut d, &mut s);
    s.withdraw_text("owner", PLAN, &storage()).unwrap();
    let out = d.builder_requests(&mut s, "C9-9-0", &[reread("q1", 1, &["humidity"], &kept)]);
    assert_eq!(out[0]["status"], "refused", "{out:?}");
    assert_eq!((out[0]["error"]["code"].as_str(), out[0]["error"]["field"].as_str()), (Some("BAD_FIELD"), Some("section")), "{out:?}");
    // the only other read section has nothing left to read: the request gets no control reading
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", &[reread("q2", 0, &["dose"], &kept)])[0]["status"], "accepted");
    assert!(request_task(&mut d, &s, "request:1").contains(KEEP));
    let next = d.acquire_for(&s, "w2", true, None, Some(&[TaskKind::Request]), 2);
    assert_ne!(next["kind"], "REQUEST", "a control reading of a section withdrawn whole: {next}");
}

#[test]
fn text_withdrawn_after_a_request_was_accepted_is_not_said_by_its_task_and_a_resend_keeps_its_acceptance() {
    let dir = Folder::new("later");
    let mut s = run(&dir, None, &[(PLAN, plan())]);
    let mut d = dispatcher(&["dose"]);
    let (kept, _) = read_all(&mut d, &mut s);
    let ask = reread("q1", 0, &["ZX-41", "printed code"], &kept);
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", std::slice::from_ref(&ask))[0]["status"], "accepted");
    s.withdraw_text("owner", PLAN, GONE).unwrap();
    // the retried answer of the builder repeats its request exactly: the acceptance it had, whatever was withdrawn since
    let again = d.builder_requests(&mut s, "C9-9-0", &[ask]);
    assert_eq!((again[0]["status"].as_str(), again[0]["replayed"].as_bool()), (Some("accepted"), Some(true)), "{again:?}");
    let prompt = request_task(&mut d, &s, "request:1");
    assert!(prompt.contains("in particular about: printed code. Quote only"), "the term that stands is still said: {prompt}");
    assert!(!prompt.contains("ZX-41") && prompt.contains(&mark(GONE)), "{prompt}");
}

// ---- a quote that names its occurrence belongs to the section of that occurrence

const PINNED: &str = "pinned.md";
const REPEATED: &str = "The dose was reduced after the interim review.";
const FIRST_ARM: &str = "In the first arm the reduction came in week four and the patients stayed on the lower dose until the end.";
const SECOND_ARM: &str = "In the second arm the reduction came in week nine and only a part of the patients stayed on the lower dose.";

/// The same sentence in each of two sections, each too long to be packed with the other.
fn pinned() -> String {
    format!("## First arm\n\n{REPEATED}\n\n{FIRST_ARM}\n\n## Second arm\n\n{REPEATED}\n\n{SECOND_ARM}\n\n")
}

#[test]
fn a_quote_that_names_its_occurrence_is_of_the_section_of_that_occurrence() {
    let dir = Folder::new("pinned");
    let mut s = run(&dir, None, &[(PINNED, pinned())]);
    let mut d = dispatcher(&["dose"]);
    // both sections read, nothing recorded
    loop {
        let t = d.acquire_for(&s, "w1", true, None, Some(&[TaskKind::Extend]), 0);
        if t["kind"] != "EXTEND" {
            break;
        }
        assert_eq!(d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[], 0)["status"], "COMMITTED");
    }
    // a reader's quote of the second occurrence, with a claim on it
    let second = pinned().rfind(REPEATED).unwrap();
    assert_ne!(second, pinned().find(REPEATED).unwrap());
    let scope = Scope { docs: vec![PINNED.into()], topic: None, ranges: Vec::new() };
    let said = "In the second arm the dose was reduced.";
    let r = s.submit_records(
        "w1",
        "T9-first-reading",
        &scope,
        &[
            json!({"kind": "observe", "local_id": "o", "doc_id": PINNED, "exact_quote": REPEATED, "quote_at": second, "terms": ["dose"]}),
            json!({"kind": "claim", "local_id": "c", "text": said, "subject": "dose", "stance": "reported", "based_on": ["o"]}),
        ],
    );
    assert!(r.error.is_none(), "{:?}", r.error);
    let (quote, claim) = (r.accepted[0], r.accepted[1]);

    // the builder's board names the section of the quote
    let mut b = Builder::new(BuilderConfig::default());
    let card = b.next_card(&s).expect("a card of the two records");
    let board = d.request_board(&s, &card).expect("requests are on");
    assert_eq!(board["sections"][quote.short()], json!([PINNED, 1]), "{board}");

    // a second reading of the second section lists the claim as recorded from it; the control reading of the first does not
    let ask = (
        0,
        json!({"op": "request", "type": "reread_gap", "local_id": "q1", "doc_id": PINNED, "section": 1, "focus": ["week nine"],
               "reason": "section_saturated", "based_on": [claim.short()]}),
    );
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", &[ask])[0]["status"], "accepted");
    let prompt = request_task(&mut d, &s, "request:1");
    assert!(prompt.contains("## Second arm") && prompt.contains(said), "the claim rests on a quote of this section: {prompt}");
    let control = request_task(&mut d, &s, "control:1");
    assert!(control.contains("## First arm") && !control.contains(said), "the claim rests on no quote of this section: {control}");
}

// ---- a coverage check chooses its sections by the text it shows

const COVER: &str = "cover.md";
const INTRO: &str = "This leaflet lists how the product is packed, stored and moved between the sites of the study, and who signs for each step.";
const PACK_KEPT: &str = "Each blister holds ten tablets and every carton holds three blisters with one leaflet in the local language.";
const PACK_GONE: &str = "Cartons are sealed against humidity with a foil that the supplier no longer makes.";
const STORED: &str = "The storage room is kept dry: its humidity is logged twice a day and stays under sixty percent all year, \
                      and the log is signed by the pharmacist of the site every week.";
const MOVED: &str = "In transport the cartons are shielded from sunlight and humidity by an insulated box with a logger inside, \
                     and the courier hands the logger file to the site on arrival.";

/// Four sections, each too long to be packed with its neighbour.
fn cover() -> String {
    format!("## Intro\n\n{INTRO}\n\n## Packaging\n\n{PACK_KEPT}\n\n{PACK_GONE}\n\n## Storage\n\n{STORED}\n\n## Transport\n\n{MOVED}\n\n")
}

#[test]
fn a_coverage_check_chooses_its_sections_by_the_text_it_shows_and_takes_none_withdrawn_whole() {
    let dir = Folder::new("coverage");
    let mut s = run(&dir, None, &[(COVER, cover()), (PLAN, plan())]);
    let mut d = dispatcher(&["humidity", "sunlight"]);
    let (kept, _) = read_all(&mut d, &mut s);
    // the question's topics stand in the storage section only: one sentence of the packaging section and the whole transport
    // section are withdrawn
    s.withdraw_text("owner", COVER, PACK_GONE).unwrap();
    s.withdraw_text("owner", COVER, &format!("## Transport\n\n{MOVED}")).unwrap();
    let ask = json!({"op": "request", "type": "check_coverage", "local_id": "q1", "doc_id": COVER, "rq_id": "RQ1",
                     "reason": "report_no_claims_for_rq", "based_on": [kept]});
    let out = d.builder_requests(&mut s, "C9-9-0", &[(0, ask)]);
    assert_eq!(out[0]["status"], "accepted", "{out:?}");
    let prompt = request_task(&mut d, &s, "request:1");
    assert!(prompt.contains("TASK CHECK_COVERAGE"), "{prompt}");
    assert_eq!(prompt.matches("SECTION doc_id=").count(), 2, "{prompt}");
    // the section that names a topic in standing text, then the report's first section
    assert!(prompt.contains(STORED) && prompt.contains(INTRO), "{prompt}");
    assert!(!prompt.contains(PACK_KEPT), "a section took a place by a topic named only in its withdrawn bytes: {prompt}");
    assert!(!prompt.contains("[withdrawn:"), "a section with nothing left to read took a place: {prompt}");
    assert!(!prompt.contains("foil") && !prompt.contains("insulated box"), "{prompt}");
}

// ---- the words of a mark are no text of a section

#[test]
fn a_coverage_check_gives_a_section_no_place_for_the_words_of_its_mark() {
    // a question about withdrawn papers: its topics are the words a mark is written in
    let dir = Folder::new("markwords");
    let mut s = run(&dir, None, &[(COVER, cover()), (PLAN, plan())]);
    let mut d = dispatcher(&["withdrawn", "bytes"]);
    let (kept, _) = read_all(&mut d, &mut s);
    s.withdraw_text("owner", COVER, STORED).unwrap();
    let ask = json!({"op": "request", "type": "check_coverage", "local_id": "q1", "doc_id": COVER, "rq_id": "RQ1",
                     "reason": "report_no_claims_for_rq", "based_on": [kept]});
    assert_eq!(d.builder_requests(&mut s, "C9-9-0", &[(0, ask)])[0]["status"], "accepted");
    let prompt = request_task(&mut d, &s, "request:1");
    // no section names a topic: the report's first two sections, not the one that shows a mark
    assert!(prompt.contains(INTRO) && prompt.contains(PACK_KEPT), "{prompt}");
    assert!(!prompt.contains("## Storage") && !prompt.contains("[withdrawn:"), "the mark of a section counted as its text: {prompt}");
}

#[test]
fn a_question_finds_no_section_by_the_words_of_a_mark() {
    let dir = Folder::new("markquestion");
    let mut s = run(&dir, None, &[(PLAN, plan())]);
    let mut d = dispatcher(&["dose"]);
    read_all(&mut d, &mut s);
    s.withdraw_text("owner", PLAN, GONE).unwrap();
    let scope = Scope { docs: vec![PLAN.into()], topic: None, ranges: Vec::new() };
    let question = json!({"kind": "question", "local_id": "q", "text": "Which papers were withdrawn?", "about": ["withdrawn"],
                          "needed": "Find what the reports say of withdrawn papers."});
    let r = s.submit_records("w3", "T9-question", &scope, &[question]);
    assert!(r.error.is_none(), "{:?}", r.error);
    // no standing text of any section names the topic: the question has no source, and no task shows a section for the mark's word
    let t = d.acquire_for(&s, "w2", true, None, Some(&[TaskKind::Investigate]), 1);
    assert_ne!(t["kind"], "INVESTIGATE", "a section was found by the word of its mark: {t}");
}
