//! The kernel card fixes of the architect's order of 04.12.2026, after benchmark 2, stage 2.1 (Fable 5.2's analysis of the refusals
//! of row A, section 5, and the cause of the link check that saw another document's sections):
//! fix 1, one meaning of supersedes for the builder and the check; fix 3, the source quotes of an exported record on the pair card in
//! place of the head that repeats the claim; fix 4, a link check shown the sections of both ends first, a repeated term counted once.

use sbgk_core::audit::builder::{Builder, BuilderConfig, Card, LINK_CRITERIA, SOURCE_QUOTES_RULE, SOURCE_QUOTE_CHARS, SUPERSEDES_RULE};
use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, ResearchQuestion};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::{quality, AuditStore, RecordId, Scope};
use sbgk_core::hash::{sha256, to_hex};
use serde_json::{json, Value};
use std::path::PathBuf;

struct Wal(PathBuf);

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn wal(tag: &str) -> Wal {
    static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = format!(
        "{}-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    Wal(std::env::temp_dir().join(format!("sbgk_cardfix1204_{tag}_{}_{nonce}.wal", std::process::id())))
}

fn dispatcher() -> Dispatcher {
    let q = ResearchQuestion { id: "RQ1".into(), text: "What changed in alpha mode?".into(), about: vec!["alpha mode".into()], ..Default::default() };
    Dispatcher::new(DispatchConfig::default(), vec![q])
}

fn read(s: &mut AuditState, agent: &str, doc: &str, quote: &str, text: &str, subject: &str, object: &str) -> (RecordId, RecordId) {
    let r = s.submit_records(
        agent,
        &format!("read-{doc}-{object}"),
        &Scope { docs: vec![doc.into()], ..Default::default() },
        &[
            json!({"kind":"observe","local_id":"o","doc_id":doc,"exact_quote":quote,"terms":[subject]}),
            json!({"kind":"claim","local_id":"c","text":text,"subject":subject,"predicate":"is","object":object,"stance":"reported","based_on":["o"]}),
        ],
    );
    assert!(r.error.is_none(), "{r:?}");
    (r.accepted[0], r.accepted[1])
}

/// The builder links `from` to `to` on its first card, and the next task is the check of that link: its prompt.
fn check_prompt(s: &mut AuditState, from: RecordId, to: RecordId, basis: &[RecordId]) -> String {
    let mut b = Builder::new(BuilderConfig::default());
    let card = b.next_card(s).expect("a card");
    let ops = [json!({"op": "link", "from": from.short(), "rel": "qualifies", "to": to.short(), "basis": basis.iter().map(|r| r.short()).collect::<Vec<_>>()})];
    let done = b.submit(s, &card.card_id, &ops);
    assert_eq!(done["status"], "CARD_DONE", "{done}");
    let t = dispatcher().acquire(s, "w1", b.caught_up(s), 1);
    assert_eq!(t["kind"], "VERIFY_LINK", "{t}");
    t["prompt"].as_str().unwrap().to_string()
}

fn shown_docs(prompt: &str) -> Vec<String> {
    prompt.split("SECTION doc_id=\"").skip(1).map(|p| p.split('"').next().unwrap().to_string()).collect()
}

#[test]
fn the_builder_and_the_check_give_supersedes_one_meaning() {
    assert!(LINK_CRITERIA.contains(SUPERSEDES_RULE), "{LINK_CRITERIA}");
    // the evolution card
    let card = Card {
        card_id: "Ctest".into(),
        cursor_from: 0,
        cursor_to: 0,
        records: vec![],
        candidates: Default::default(),
        neighbors: vec![],
        concept_types: vec![],
        max_ops: 4,
        max_links: 4,
        pair: Some(json!({"metadata":{"kind":"evolution","pairs":[]}})),
        ontology: None,
        review: None,
        functions: None,
        sources: Default::default(),
    };
    let evolution = card.prompt();
    assert!(evolution.contains(SUPERSEDES_RULE), "{evolution}");
    assert!(!evolution.contains("only for the same thing and scope; it need not name"), "the card's own meaning is gone: {evolution}");
    let other = evolution.replace(SUPERSEDES_RULE, "");
    assert!(!other.contains("deprecat") && !other.contains("supersedes an earlier"), "no meaning of the card's own: {evolution}");
    // the plain pair card and the record card take it from the criteria
    let pair = Card { pair: Some(json!({"metadata":{"kind":"pair"}})), ..card.clone() };
    assert!(pair.prompt().contains(LINK_CRITERIA) && pair.prompt().contains(SOURCE_QUOTES_RULE), "{}", pair.prompt());
    // the check: the criteria carry the meaning, and the check's own rules no second one
    let w = wal("one-meaning");
    let docs = vec![("a".to_string(), b"# A\nAlpha mode uses beta.\nAlpha mode uses gamma.\n".to_vec())];
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "cardfix-1", sha256(b"toy")).unwrap();
    let (o1, c1) = read(&mut s, "w9", "a", "Alpha mode uses beta.", "Alpha mode uses beta.", "alpha mode", "beta");
    let (o2, c2) = read(&mut s, "w8", "a", "Alpha mode uses gamma.", "Alpha mode uses gamma.", "alpha mode", "gamma");
    let check = check_prompt(&mut s, c2, c1, &[o1, o2]);
    assert!(check.contains(SUPERSEDES_RULE), "{check}");
    // the criteria come twice (the task and the record formats), the same text both times; no other meaning is left
    let other = check.replace(SUPERSEDES_RULE, "");
    assert!(!other.contains("deprecat") && !other.contains("supersedes holds"), "no meaning of the check's own: {check}");
    assert!(check.contains("Each quote shows its report date"), "the check keeps its date rule: {check}");
}

#[test]
fn a_link_check_shows_the_sections_of_both_ends_before_a_third_document_that_ties_with_them() {
    // row B of stage 2.1: six sections tied, and two of a document whose id comes first took both places
    let w = wal("ends-first");
    let docs = vec![
        ("0foreign".to_string(), b"# F\nAlpha mode, beta and gamma are named here.\n".to_vec()),
        ("a".to_string(), b"# A\nAlpha mode uses beta.\n".to_vec()),
        ("b".to_string(), b"# B\nAlpha mode uses gamma.\n".to_vec()),
    ];
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "cardfix-4a", sha256(b"toy")).unwrap();
    let (o1, c1) = read(&mut s, "w9", "a", "Alpha mode uses beta.", "Alpha mode uses beta.", "alpha mode", "beta");
    let (o2, c2) = read(&mut s, "w8", "b", "Alpha mode uses gamma.", "Alpha mode uses gamma.", "alpha mode", "gamma");
    let check = check_prompt(&mut s, c2, c1, &[o1, o2]);
    let mut shown = shown_docs(&check);
    shown.sort();
    assert_eq!(shown, ["a", "b"], "{check}");
}

#[test]
fn a_term_both_ends_name_counts_once_for_the_place_left_after_their_section() {
    // both ends in one section: one place is theirs, the other goes to the word search, where "alpha mode" (named by both claims)
    // counted twice gave the document that only names it a tie with one that names two other terms, and the earlier id won
    let w = wal("dedup");
    let docs = vec![
        ("0f".to_string(), b"# F\nThe alpha mode is old.\n".to_vec()),
        ("a".to_string(), b"# A\nAlpha mode uses beta.\nAlpha mode uses gamma.\n".to_vec()),
        ("z".to_string(), b"# Z\nBeta and gamma remain.\n".to_vec()),
    ];
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "cardfix-4b", sha256(b"toy")).unwrap();
    let (o1, c1) = read(&mut s, "w9", "a", "Alpha mode uses beta.", "Alpha mode uses beta.", "alpha mode", "beta");
    let (o2, c2) = read(&mut s, "w8", "a", "Alpha mode uses gamma.", "Alpha mode uses gamma.", "alpha mode", "gamma");
    let check = check_prompt(&mut s, c2, c1, &[o1, o2]);
    assert_eq!(shown_docs(&check), ["a", "z"], "{check}");
}

#[test]
fn a_link_check_shows_the_sections_of_every_quote_of_an_end_not_only_its_first() {
    // Carbon's review of PR 100: an end that rests on two quotes in two sections had only the section of its first quote placed,
    // and the second place went to the word search, where a third document that repeats the quotes of both ends took it
    let w = wal("all-quotes");
    let mut a = String::from("# A1\nAlpha mode uses beta.\nAlpha mode uses gamma.\n");
    a += &"Filler line of section one.\n".repeat(180);
    a += "\n# A2\nGamma replaced delta.\n";
    a += &"Filler line of section two.\n".repeat(70);
    let foreign = b"# F\nAlpha mode uses beta. Alpha mode uses gamma. Gamma replaced delta.\n".to_vec();
    let docs = vec![("0foreign".to_string(), foreign), ("a".to_string(), a.into_bytes())];
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "cardfix-4c", sha256(b"toy")).unwrap();
    let (o1, c1) = read(&mut s, "w9", "a", "Alpha mode uses beta.", "Alpha mode uses beta.", "alpha mode", "beta");
    let r = s.submit_records(
        "w8",
        "read-a-two",
        &Scope { docs: vec!["a".into()], ..Default::default() },
        &[
            json!({"kind":"observe","local_id":"o2","doc_id":"a","exact_quote":"Alpha mode uses gamma.","terms":["alpha mode"]}),
            json!({"kind":"observe","local_id":"o3","doc_id":"a","exact_quote":"Gamma replaced delta.","terms":["gamma"]}),
            json!({"kind":"claim","local_id":"c","text":"Alpha mode uses gamma, which replaced delta.","subject":"alpha mode","predicate":"is","object":"gamma","stance":"reported","based_on":["o2","o3"]}),
        ],
    );
    assert!(r.error.is_none(), "{r:?}");
    let (o2, o3, c2) = (r.accepted[0], r.accepted[1], r.accepted[2]);
    let check = check_prompt(&mut s, c2, c1, &[o1, o2, o3]);
    assert_eq!(shown_docs(&check), ["a", "a"], "{check}");
    assert!(check.contains("# A2\nGamma replaced delta."), "the section of the second quote is shown: {check}");
}

fn export(run: &str, id: &str, text: &str, quotes: &str) -> String {
    format!("yuce-export/1 run={run} seal={} records=1\n\nRecord {id}: {text}{quotes}\n", "e".repeat(64))
}

/// Two exports of reading runs, the old and the new state of alpha mode, read by w1 and w2, their claims mapped to one concept:
/// the builder's evolution card for the pair.
fn evolution_over_exports(old_quotes: &str) -> (Wal, AuditState, Vec<(RecordId, RecordId)>, Value) {
    let (ida, idb) = ("a".repeat(64), "b".repeat(64));
    let e0 = export("r0", &ida, "Alpha mode is on.", old_quotes);
    let e1 = export("r1", &idb, "Alpha mode is removed.", " Quotes: [d_src1] \"Remove alpha mode.\"");
    evolution_over([(e0, format!("Record {ida}: Alpha mode is on.")), (e1, format!("Record {idb}: Alpha mode is removed."))])
}

/// Two documents `e0` (old) and `e1` (new), each with the quote its reader observes: the builder's evolution card for the pair.
fn evolution_over(docs: [(String, String); 2]) -> (Wal, AuditState, Vec<(RecordId, RecordId)>, Value) {
    let w = wal("evolution");
    let quotes = [docs[0].1.clone(), docs[1].1.clone()];
    let docs = vec![("e0".to_string(), docs[0].0.clone().into_bytes()), ("e1".to_string(), docs[1].0.clone().into_bytes())];
    let mut o = AuditOntology::base();
    o["concepts"] = json!([{"type":"Component","name":"alpha","aliases":[]}]);
    let mut s = AuditState::create(&w.0, &o, &docs, "cardfix-3", sha256(b"toy")).unwrap();
    let q = json!({"evolution_cards":true,"evolution_document_order":["e0","e1"]});
    let r = s
        .submit_operations_id(
            "config",
            "kernel",
            &[],
            Some(json!({"key":"audit:mcp:coverage","from":0,"to":0,"context":{"graph_quality":q,"section_bytes":6000,"circle_readers":["w1","w2","w3"]}})),
        )
        .unwrap();
    assert_eq!(r["checkpointed"], true);
    let ends = vec![
        read(&mut s, "w1", "e0", &quotes[0], "Alpha mode is on.", "alpha", "on"),
        read(&mut s, "w2", "e1", &quotes[1], "Alpha mode is removed.", "alpha", "removed"),
    ];
    let concept = s.candidates("alpha", 1)[0].id;
    for (i, (_, c)) in ends.iter().enumerate() {
        let v = s
            .submit_operations_id(
                &format!("map{i}"),
                "builder",
                &[json!({"kind":"map_term","record":to_hex(&c.0),"term":"alpha","concept":to_hex(&concept.0)})],
                None,
            )
            .unwrap();
        assert!(v["error"].is_null(), "{v}");
    }
    assert!(!quality::evolution::detect(&s).is_empty(), "the two states make a pair");
    let mut b = Builder::new(BuilderConfig { max_records: 16, ..Default::default() });
    while let Some(c) = b.next_card(&s) {
        assert_eq!(b.submit(&mut s, &c.card_id, &[])["status"], "CARD_DONE");
    }
    b.prepare_pairs(&s, true);
    let card = b.next_card(&s).expect("the evolution card").to_json();
    assert_eq!(card["kind"], "EVOLUTION_LINK_CARD", "{card}");
    (w, s, ends, card)
}

fn shown_observe<'a>(card: &'a Value, id: &RecordId) -> &'a Value {
    card["neighbors"].as_array().unwrap().iter().chain(card["records"].as_array().unwrap()).find(|r| r["id"] == id.short()).expect("the observe is on the card")
}

#[test]
fn a_pair_card_shows_the_source_quotes_of_an_exported_record_in_place_of_the_head_that_repeats_the_claim() {
    let (_w, s, ends, card) = evolution_over_exports(" Quotes: [d_src0] \"Alpha mode **MUST** be on.\" ; [d_src0] \"It stays on.\"");
    let (o0, c0) = ends[0];
    let old = shown_observe(&card, &o0);
    assert_eq!(old["source_quotes"], "\"Alpha mode **MUST** be on.\" ; \"It stays on.\"", "{old}");
    assert_eq!(old["quote"], format!("same text as claim {}", c0.short()), "{old}");
    let new = shown_observe(&card, &ends[1].0);
    assert_eq!(new["source_quotes"], "\"Remove alpha mode.\"", "{new}");
    assert!(card["prompt"].as_str().unwrap().contains(SOURCE_QUOTES_RULE), "{}", card["prompt"]);
    // the journal keeps the observe as it was quoted: the card only shows it otherwise
    assert_eq!(s.record(&o0).unwrap().quote.unwrap(), format!("Record {}: Alpha mode is on.", "a".repeat(64)));
}

#[test]
fn source_quotes_are_cut_to_their_limit_and_a_paragraph_without_quotes_keeps_its_head() {
    let long = "x".repeat(SOURCE_QUOTE_CHARS + 50);
    let (_w, _s, ends, card) = evolution_over_exports(&format!(" Quotes: [d_src0] \"{long}\""));
    let old = shown_observe(&card, &ends[0].0);
    let quotes = old["source_quotes"].as_str().unwrap();
    assert_eq!(quotes.chars().count(), SOURCE_QUOTE_CHARS, "{quotes}");
    assert!(quotes.ends_with('…') && quotes.starts_with("\"xxx"), "{quotes}");
    // a record that rests on claims only: nothing to show, and its head names the claim it repeats
    let (_w, _s, ends, card) = evolution_over_exports(&format!(" Rests on: {}", "c".repeat(64)));
    let old = shown_observe(&card, &ends[0].0);
    assert!(old.get("source_quotes").is_none(), "{old}");
    assert_eq!(old["quote"], format!("same text as claim {}", ends[0].1.short()), "{old}");
}

#[test]
fn a_source_quote_that_holds_a_separator_of_its_own_is_kept_whole() {
    // Carbon's review of PR 100: an export escapes no quote mark, and a quote of code split at its own `" ; [`
    let (_w, _s, ends, card) = evolution_over_exports(" Quotes: [d_src0] \"Use \"a\" ; [1, 2] as input.\" ; [d_src0] \"It stays on.\"");
    let old = shown_observe(&card, &ends[0].0);
    assert_eq!(old["source_quotes"], "\"Use \"a\" ; [1, 2] as input.\" ; \"It stays on.\"", "{old}");
}

#[test]
fn a_cut_keeps_an_escaped_backslash_whole_and_drops_half_of_one() {
    // the export writes a backslash as `\\`; the cut falls after it (even run: kept) or between its two halves (odd run: dropped)
    for (xs, end) in [(SOURCE_QUOTE_CHARS - 4, "\\\\…"), (SOURCE_QUOTE_CHARS - 3, "x…")] {
        let quote = format!("{}\\\\{}", "x".repeat(xs), "y".repeat(60));
        let (_w, _s, ends, card) = evolution_over_exports(&format!(" Quotes: [d_src0] \"{quote}\""));
        let quotes = shown_observe(&card, &ends[0].0)["source_quotes"].as_str().unwrap().to_string();
        assert!(quotes.ends_with(end), "{quotes}");
        let want = if end == "x…" { SOURCE_QUOTE_CHARS - 1 } else { SOURCE_QUOTE_CHARS };
        assert_eq!(quotes.chars().count(), want, "{quotes}");
    }
}

#[test]
fn a_claim_text_that_names_the_quotes_part_is_not_taken_for_it() {
    // review of PR 100: the part is looked for after the head the observe quoted
    let (ida, idb) = ("a".repeat(64), "b".repeat(64));
    let head = format!("Record {ida}: Alpha mode is on. Quotes: [x] is a syntax.");
    let e0 = export("r0", &ida, "Alpha mode is on. Quotes: [x] is a syntax.", " Quotes: [d_src0] \"Alpha mode **MUST** be on.\"");
    let e1 = export("r1", &idb, "Alpha mode is removed.", " Quotes: [d_src1] \"Remove alpha mode.\"");
    let (_w, _s, ends, card) = evolution_over([(e0, head), (e1, format!("Record {idb}: Alpha mode is removed."))]);
    assert_eq!(shown_observe(&card, &ends[0].0)["source_quotes"], "\"Alpha mode **MUST** be on.\"", "{card}");
}

#[test]
fn a_head_quoted_only_in_part_is_shown_as_it_was_quoted() {
    // where the quoted head ends inside the claim text, the paragraph's parts cannot be told from the claim: nothing is changed
    let (ida, idb) = ("a".repeat(64), "b".repeat(64));
    let part = format!("Record {ida}: Alpha mode");
    let e0 = export("r0", &ida, "Alpha mode is on. Quotes: [x] \"no\".", " Quotes: [d_src0] \"Alpha mode **MUST** be on.\"");
    let e1 = export("r1", &idb, "Alpha mode is removed.", " Quotes: [d_src1] \"Remove alpha mode.\"");
    let (_w, _s, ends, card) = evolution_over([(e0, part.clone()), (e1, format!("Record {idb}: Alpha mode is removed."))]);
    let old = shown_observe(&card, &ends[0].0);
    assert_eq!(old["quote"], part, "{old}");
    assert!(old.get("source_quotes").is_none(), "{old}");
}

#[test]
fn an_observe_of_an_ordinary_document_is_shown_on_the_pair_card_as_it_was_quoted() {
    // a page that begins with "Record " is no export: no header line
    let old = "Record keeping: alpha mode is on.".to_string();
    let new = "Alpha mode is removed.".to_string();
    let (_w, _s, ends, card) = evolution_over([(format!("{old}\n"), old.clone()), (format!("{new}\n"), new)]);
    let shown = shown_observe(&card, &ends[0].0);
    assert_eq!(shown["quote"], old, "{shown}");
    assert!(shown.get("source_quotes").is_none(), "{shown}");
}
