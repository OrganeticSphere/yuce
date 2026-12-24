//! Rules 5 on the swarm's own path. A reader answers a task through the dispatcher (`Dispatcher::submit`, the path of
//! `audit_submit`), and the dispatcher checks each observe line before the kernel does. A line that names the occurrence of its
//! quote (`quote_at`) is checked at that occurrence, as the kernel checks it: a repeated quote is taken there, a wrong offset
//! and an occurrence outside the task get the kernel's own refusal, the clause rules are read from the place named, and the
//! quote is not rewritten on the way. A field the kernel does not take (the rules 4, a value that is no offset) is the
//! kernel's to refuse.

use sbgk_core::audit::builder::{Builder, BuilderConfig};
use sbgk_core::audit::directives::{unstored_problems, DispatchConfig, Dispatcher, ResearchQuestion, TaskKind};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, Scope};
use serde_json::{json, Value};
use std::path::PathBuf;

const ARMS: &str = "arms.md";
const RULES_4: &str = "r2r-audit-rules/4";
const REPEATED: &str = "The dose was reduced after the interim review.";
const FIRST_ARM: &str = "In the first arm the reduction came in week four and the patients stayed on the lower dose until the end.";
const SECOND_ARM: &str = "In the second arm the reduction came in week nine and only a part of the patients stayed on the lower dose.";

/// The same sentence in each of two sections, each too long to be packed with the other.
fn arms() -> String {
    format!("## First arm\n\n{REPEATED}\n\n{FIRST_ARM}\n\n## Second arm\n\n{REPEATED}\n\n{SECOND_ARM}\n\n")
}

/// Where the repeated sentence starts in each section.
fn places() -> (usize, usize) {
    let (first, second) = (arms().find(REPEATED).unwrap(), arms().rfind(REPEATED).unwrap());
    assert_ne!(first, second);
    (first, second)
}

/// The scope of a task over the second section alone.
fn second_section() -> Scope {
    let text = arms();
    Scope { docs: vec![ARMS.into()], topic: None, ranges: vec![(ARMS.into(), text.find("## Second arm").unwrap(), text.len())] }
}

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_swarm_quote_at_{tag}_{}_{nanos}_{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Folder, rules: Option<&str>, doc: &str, text: &str) -> AuditState {
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "swarm-quote-at", vec![(doc.to_string(), text.as_bytes().to_vec())]).unwrap();
    if let Some(rules) = rules {
        s.set_rules_version(rules).unwrap();
    }
    s.start_journal(&dir.0.join("run.wal"), &GenesisSpec::default()).unwrap();
    s
}

fn dispatcher() -> Dispatcher {
    let q = ResearchQuestion { id: "RQ1".into(), text: "What is said?".into(), about: vec!["dose".into()], ..Default::default() };
    Dispatcher::new(DispatchConfig { section_bytes: 300, max_requests: 20, relation_lines: false, ..Default::default() }, vec![q])
}

/// The first reading of the section under `heading`, taken by `w1`; every section before it is answered with nothing.
fn task_of(d: &mut Dispatcher, s: &mut AuditState, heading: &str) -> Value {
    loop {
        let t = d.acquire_for(s, "w1", true, None, Some(&[TaskKind::Extend]), 0);
        assert_eq!(t["kind"], "EXTEND", "no first reading shows {heading}: {t}");
        if t["prompt"].as_str().unwrap().contains(heading) {
            return t;
        }
        assert_eq!(d.submit(s, t["task_id"].as_str().unwrap(), "w1", &[], 0)["status"], "COMMITTED");
    }
}

fn observe(local: &str, doc: &str, quote: &str, at: Option<Value>) -> Value {
    let mut line = json!({"kind": "observe", "local_id": local, "doc_id": doc, "exact_quote": quote, "terms": ["dose"]});
    if let Some(at) = at {
        line["quote_at"] = at;
    }
    line
}

/// What the dispatcher says of one line before the kernel sees it.
fn problems(s: &AuditState, scope: &Scope, line: Value) -> Vec<Value> {
    unstored_problems(s, scope, &Default::default(), &[], std::slice::from_ref(&line), &[(0, line.clone())])
}

/// The refusal of the one line an answer was refused for.
fn refusal(answer: &Value) -> &Value {
    assert_eq!(answer["refused"].as_array().map(Vec::len), Some(1), "{answer}");
    &answer["refused"][0]["error"]
}

#[test]
fn a_reader_names_the_occurrence_of_a_repeated_quote_and_the_record_stands_there() {
    let dir = Folder::new("taken");
    let mut s = run(&dir, None, ARMS, &arms());
    let mut d = dispatcher();
    let (_, second) = places();
    let t = task_of(&mut d, &mut s, "## Second arm");
    let p = t["local_id_prefix"].as_str().unwrap();
    let lines = [
        observe(&format!("{p}o1"), ARMS, REPEATED, Some(json!(second))),
        json!({"kind": "claim", "local_id": format!("{p}c1"), "text": "In the second arm the dose was reduced.", "subject": "dose", "stance": "reported",
               "based_on": [format!("{p}o1")]}),
    ];
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &lines, 0);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(r["accepted"].as_array().map(Vec::len), Some(2), "{r}");
    // the quote is bound to the occurrence its reader named
    let bound = s.bound_quotes(ARMS);
    assert_eq!(bound.iter().map(|(_, a, b)| (*a, *b)).collect::<Vec<_>>(), [(second, second + REPEATED.len())]);
    // and it is a quote of the second section: on the builder's board
    let mut b = Builder::new(BuilderConfig::default());
    let card = b.next_card(&s).expect("a card of the two records");
    let board = d.request_board(&s, &card).expect("requests are on");
    assert_eq!(board["sections"][bound[0].0.short()], json!([ARMS, 1]), "{board}");
}

#[test]
fn the_same_quote_without_its_occurrence_is_refused_as_ambiguous_as_before() {
    let dir = Folder::new("unnamed");
    let mut s = run(&dir, None, ARMS, &arms());
    let mut d = dispatcher();
    let t = task_of(&mut d, &mut s, "## Second arm");
    let p = t["local_id_prefix"].as_str().unwrap();
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&format!("{p}o1"), ARMS, REPEATED, None)], 0);
    assert_eq!(refusal(&r)["code"], "AMBIGUOUS_QUOTE_SPAN", "{r}");
    assert!(s.bound_quotes(ARMS).is_empty());
}

#[test]
fn a_wrong_offset_and_an_occurrence_outside_the_task_get_the_refusals_of_the_kernel() {
    let dir = Folder::new("wrong");
    let mut s = run(&dir, None, ARMS, &arms());
    let (first, second) = places();
    let both = json!([[first, first + REPEATED.len()], [second, second + REPEATED.len()]]);
    let scope = second_section();

    // the bytes at the offset are not the quote
    let p = problems(&s, &scope, observe("o", ARMS, REPEATED, Some(json!(second + 1))));
    assert_eq!(p.len(), 1, "{p:?}");
    let e = &p[0]["error"];
    assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("QUOTE_NOT_FOUND_IN_BYTES"), Some("quote_at")), "{e}");
    assert_eq!(e["message"], "the bytes at quote_at are not the quote: name the offset of one of its occurrences");
    assert_eq!(e["expected_by_kernel"]["candidate_spans"], both);
    assert_eq!(p[0]["quote_at_one_of"], json!([second]), "the occurrence of this task's section: {p:?}");

    // the occurrence named is the quote, in a section this task does not hold
    let p = problems(&s, &scope, observe("o", ARMS, REPEATED, Some(json!(first))));
    assert_eq!(p.len(), 1, "{p:?}");
    let e = &p[0]["error"];
    assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("BAD_FIELD"), Some("quote_at")), "{e}");
    assert_eq!(e["message"], "quote is outside the issued byte ranges");
    assert_eq!(p[0]["quote_at_one_of"], json!([second]), "{p:?}");

    // a quote that stands nowhere is refused as it is without an occurrence
    let p = problems(&s, &scope, observe("o", ARMS, "The dose was doubled.", Some(json!(second))));
    let e = &p[0]["error"];
    assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("QUOTE_NOT_FOUND_IN_BYTES"), Some("exact_quote")), "{e}");
    assert!(p[0].get("quote_at_one_of").is_none(), "{p:?}");

    // the same through a task: the line is refused, nothing is stored, and the refusal names the occurrence to choose
    let mut d = dispatcher();
    let t = task_of(&mut d, &mut s, "## Second arm");
    let local = format!("{}o1", t["local_id_prefix"].as_str().unwrap());
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&local, ARMS, REPEATED, Some(json!(second + 1)))], 0);
    let e = refusal(&r);
    assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("QUOTE_NOT_FOUND_IN_BYTES"), Some("quote_at")), "{r}");
    assert_eq!(e["expected_by_kernel"]["quote_at_one_of"], json!([second]), "{r}");
    assert!(s.bound_quotes(ARMS).is_empty());
}

#[test]
fn a_field_the_kernel_does_not_take_is_refused_by_the_kernel() {
    let (_, second) = places();
    // the rules 4 have no such field; under the rules 5 it is a whole number from 0 to 2^53-1, and every invalid value names `quote_at`
    let cases = [
        (Some(RULES_4), json!(second), "quote_at"),
        (None, json!(second.to_string()), "quote_at"),
        (None, Value::Null, "quote_at"),
        (None, json!(-1), "quote_at"),
        (None, json!(11.5), "quote_at"),
        (None, json!(1u64 << 53), "quote_at"),
    ];
    for (rules, at, field) in cases {
        let dir = Folder::new("field");
        let mut s = run(&dir, rules, ARMS, &arms());
        // the dispatcher says nothing of the quote of such a line
        let said = problems(&s, &second_section(), observe("o", ARMS, REPEATED, Some(at.clone())));
        assert!(said.is_empty(), "{rules:?} {at}: {said:?}");
        let mut d = dispatcher();
        let t = task_of(&mut d, &mut s, "## Second arm");
        let local = format!("{}o1", t["local_id_prefix"].as_str().unwrap());
        let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&local, ARMS, REPEATED, Some(at.clone()))], 0);
        let e = refusal(&r);
        assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("BAD_FIELD"), Some(field)), "{rules:?} {at}: {r}");
        assert!(s.bound_quotes(ARMS).is_empty());
    }
}

#[test]
fn the_refusal_of_an_ambiguous_quote_names_the_occurrences_to_choose_under_the_rules_5_alone() {
    let (first, second) = places();
    let whole = Scope { docs: vec![ARMS.into()], topic: None, ranges: Vec::new() };
    let line = || observe("o", ARMS, REPEATED, None);

    let dir = Folder::new("hint5");
    let mut s = run(&dir, None, ARMS, &arms());
    let p = problems(&s, &second_section(), line());
    assert_eq!(p[0]["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "{p:?}");
    assert_eq!(p[0]["quote_at_one_of"], json!([second]), "the occurrences inside the task's sections: {p:?}");
    assert!(p[0]["hint"].as_str().unwrap().contains("quote_at"), "{p:?}");
    assert!(p[0]["exact_bytes_in_section"].is_string(), "the extension is offered as before: {p:?}");
    assert_eq!(problems(&s, &whole, line())[0]["quote_at_one_of"], json!([first, second]));
    // through a task the refusal carries them to the reader
    let mut d = dispatcher();
    let t = task_of(&mut d, &mut s, "## Second arm");
    let local = format!("{}o1", t["local_id_prefix"].as_str().unwrap());
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&local, ARMS, REPEATED, None)], 0);
    assert_eq!(refusal(&r)["expected_by_kernel"]["quote_at_one_of"], json!([second]), "{r}");
    // an occurrence the owner withdrew is none to choose
    s.withdraw_text_at("owner", ARMS, REPEATED, second).unwrap();
    let p = problems(&s, &second_section(), line());
    assert_eq!(p[0]["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "{p:?}");
    assert_eq!(p[0]["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + REPEATED.len()]]), "{p:?}");
    assert!(p[0].get("quote_at_one_of").is_none() && !p[0]["hint"].as_str().unwrap().contains("quote_at"), "{p:?}");
    assert_eq!(problems(&s, &whole, line())[0]["quote_at_one_of"], json!([first]));
    let wrong_at = problems(&s, &whole, observe("o", ARMS, REPEATED, Some(json!(second + 1))));
    assert_eq!(wrong_at[0]["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + REPEATED.len()]]), "{wrong_at:?}");

    // the rules 4 take no quote_at: the refusal is what it was
    let dir = Folder::new("hint4");
    let s = run(&dir, Some(RULES_4), ARMS, &arms());
    let p = problems(&s, &second_section(), line());
    assert_eq!(p[0]["error"]["code"], "AMBIGUOUS_QUOTE_SPAN", "{p:?}");
    assert!(p[0].get("quote_at_one_of").is_none() && !p[0]["hint"].as_str().unwrap().contains("quote_at"), "{p:?}");
    assert!(p[0]["exact_bytes_in_section"].is_string(), "{p:?}");
}

#[test]
fn the_clause_of_a_quote_is_read_at_the_occurrence_it_names() {
    const PUMPS: &str = "pumps.md";
    let text = "## A\n\nThe pump does not start when the valve is shut.\n\n## B\n\nIt can start when the valve is shut.\n";
    let quote = "start when the valve is shut.";
    let (first, second) = (text.find(quote).unwrap(), text.rfind(quote).unwrap());
    let whole = Scope { docs: vec![PUMPS.into()], topic: None, ranges: Vec::new() };
    let dir = Folder::new("clause");
    let s = run(&dir, None, PUMPS, text);
    // at the first occurrence the quote is cut from its negation: refused, with the whole sentence and where it starts
    let p = problems(&s, &whole, observe("o", PUMPS, quote, Some(json!(first))));
    assert_eq!(p.len(), 1, "{p:?}");
    assert_eq!(p[0]["negation_before"], "The pump does not", "{p:?}");
    assert_eq!(p[0]["exact_bytes_in_section"], "The pump does not start when the valve is shut.");
    let sentence = text.find("The pump").unwrap();
    assert_eq!(p[0]["suggested_span"]["start_byte"], sentence);
    assert_eq!(p[0]["suggested_quote_at"], sentence, "the occurrence to name with the bytes suggested: {p:?}");
    // at the second it says what its sentence says
    assert!(problems(&s, &whole, observe("o", PUMPS, quote, Some(json!(second)))).is_empty());
}

#[test]
fn a_quote_that_names_its_occurrence_is_not_rewritten_on_the_way_to_the_kernel() {
    const VALVES: &str = "valves.md";
    let text = "## Valves\n\nThe red\nvalve stays shut in winter and the pump runs at night only.\n";
    let (folded, raw) = ("The red valve stays shut in winter", "The red\nvalve stays shut in winter");
    let at = text.find(raw).unwrap();
    // without an occurrence a quote folded over one line break is stored as the bytes of the source, as before
    let dir = Folder::new("fold");
    let mut s = run(&dir, None, VALVES, text);
    let mut d = dispatcher();
    let t = task_of(&mut d, &mut s, "## Valves");
    let local = format!("{}o1", t["local_id_prefix"].as_str().unwrap());
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&local, VALVES, folded, None)], 0);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(s.bound_quotes(VALVES).iter().map(|(_, a, b)| (*a, *b)).collect::<Vec<_>>(), [(at, at + raw.len())]);
    // with one, the quote is the reader's own bytes: they are not at the place named, and the refusal shows the bytes that are
    let dir = Folder::new("kept");
    let mut s = run(&dir, None, VALVES, text);
    let mut d = dispatcher();
    let t = task_of(&mut d, &mut s, "## Valves");
    let local = format!("{}o1", t["local_id_prefix"].as_str().unwrap());
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[observe(&local, VALVES, folded, Some(json!(at)))], 0);
    let e = refusal(&r);
    assert_eq!((e["code"].as_str(), e["field"].as_str()), (Some("QUOTE_NOT_FOUND_IN_BYTES"), Some("exact_quote")), "{r}");
    assert_eq!(e["expected_by_kernel"]["exact_bytes_in_section"], raw, "{r}");
    assert_eq!(e["expected_by_kernel"]["suggested_quote_at"], at, "{r}");
    assert!(s.bound_quotes(VALVES).is_empty());
}
