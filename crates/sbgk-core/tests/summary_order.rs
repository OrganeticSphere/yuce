//! The order of a summary's claims as a point another crate may supply (`directives::summary_order`): a question that is not one
//! of change never sees it, a dispatcher without one runs as before, what an order gives is checked as a whole, and the claims it
//! shows after the cut take no room of the cut.

use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, ResearchQuestion, SummaryOrder, SummaryView};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::{AuditStore, RecordId, Scope};
use sbgk_core::hash::sha256;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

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
    Wal(std::env::temp_dir().join(format!("summary-order-{tag}-{nonce}-{}.wal", std::process::id())))
}

/// Four reports of four dates, each with one quote and one claim about the reactor: the quotes and the claims, in report order.
fn four_reports(quality: Value) -> (Wal, AuditState, Vec<RecordId>, Vec<RecordId>) {
    let w = wal("window");
    let docs = (0..4).map(|i| (format!("d{i}"), format!("+++\ndate = \"2026-10-0{}\"\n+++\nReactor state {i}.", i + 1).into_bytes())).collect::<Vec<_>>();
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "summary-order-test", sha256(b"summary-order")).unwrap();
    let r = s
        .submit_operations_id(
            "config",
            "kernel",
            &[],
            Some(json!({"key":"audit:mcp:coverage","from":0,"to":0,"context":{"graph_quality":quality,"section_bytes":6000}})),
        )
        .unwrap();
    assert_eq!(r["checkpointed"], true);
    let (mut quotes, mut claims) = (vec![], vec![]);
    for i in 0..4 {
        let doc = format!("d{i}");
        let r = s.submit_records(
            "reader",
            &format!("read{i}"),
            &Scope { docs: vec![doc.clone()], ..Default::default() },
            &[
                json!({"kind":"observe","local_id":"o","doc_id":doc,"exact_quote":format!("Reactor state {i}."),"terms":["reactor"]}),
                json!({"kind":"claim","local_id":"c","text":format!("Reactor has state {i}."),"subject":"reactor","stance":"reported","based_on":["o"]}),
            ],
        );
        assert!(r.error.is_none(), "{r:?}");
        quotes.push(r.accepted[0]);
        claims.push(r.accepted[1]);
    }
    (w, s, quotes, claims)
}

fn question(of_change: bool) -> ResearchQuestion {
    ResearchQuestion {
        id: "RQ1".into(),
        text: "What is said about the reactor?".into(),
        about: vec!["reactor".into()],
        stances: if of_change { vec!["superseded".into()] } else { vec![] },
        ..Default::default()
    }
}

fn dispatcher(of_change: bool, cfg: DispatchConfig, order: Option<Arc<dyn SummaryOrder>>) -> Dispatcher {
    let mut d = Dispatcher::new(cfg, vec![question(of_change)]);
    if let Some(order) = order {
        d.set_summary_order(order);
    }
    d
}

fn window(d: &Dispatcher, s: &AuditState) -> Value {
    d.offline_diagnostics(s)["summary_windows"]["RQ1"].clone()
}

fn prompt(w: &Value) -> &str {
    w["prompt"].as_str().unwrap()
}

/// What it was made with, whatever the view.
#[derive(Debug)]
struct Fixed {
    order: Option<Vec<RecordId>>,
    after: Vec<(RecordId, RecordId)>,
}
impl SummaryOrder for Fixed {
    fn order(&self, _: &SummaryView) -> Option<Vec<RecordId>> {
        self.order.clone()
    }
    fn after(&self, _: &SummaryView, _: &[RecordId]) -> Vec<(RecordId, RecordId)> {
        self.after.clone()
    }
}
fn fixed(order: &[RecordId], after: &[(RecordId, RecordId)]) -> Option<Arc<dyn SummaryOrder>> {
    Some(Arc::new(Fixed { order: Some(order.to_vec()), after: after.to_vec() }))
}

/// The chosen claims of the view, the last of the journal first.
#[derive(Debug)]
struct Reversed;
impl SummaryOrder for Reversed {
    fn order(&self, view: &SummaryView) -> Option<Vec<RecordId>> {
        Some(view.claims.iter().rev().filter(|c| c.chosen).map(|c| c.record.id).collect())
    }
}

/// The kernel's own order, and what the view held: the ids of the standing claims chosen and of the claims that fell.
#[derive(Debug, Default)]
struct Looks(std::sync::Mutex<(Vec<RecordId>, Vec<RecordId>)>);
impl SummaryOrder for Looks {
    fn order(&self, view: &SummaryView) -> Option<Vec<RecordId>> {
        assert!(view.fallen.iter().all(|c| !c.chosen && !c.leading));
        *self.0.lock().unwrap() = (view.claims.iter().filter(|c| c.chosen).map(|c| c.record.id).collect(), view.fallen.iter().map(|c| c.record.id).collect());
        None
    }
}

#[test]
fn an_order_sees_the_claims_of_the_question_that_fell_and_may_name_none_of_them() {
    let (_w, mut s, quotes, claims) = four_reports(json!({}));
    let looks = Arc::new(Looks::default());
    window(&dispatcher(true, two_claims(), Some(looks.clone())), &s);
    assert_eq!(*looks.0.lock().unwrap(), (claims.clone(), vec![]), "nothing fell yet");
    s.revoke_observation("owner", &quotes[1]).unwrap();
    window(&dispatcher(true, two_claims(), Some(looks.clone())), &s);
    assert_eq!(*looks.0.lock().unwrap(), (vec![claims[0], claims[2], claims[3]], vec![claims[1]]));
    // seen, never shown: an order that names it is refused as a whole
    let w = window(&dispatcher(true, two_claims(), fixed(&[claims[1], claims[0]], &[])), &s);
    assert_eq!(w["summary_order"]["by"], "kernel", "{w}");
    let w = window(&dispatcher(true, two_claims(), fixed(&[claims[3], claims[2]], &[(claims[1], claims[3])])), &s);
    assert!(w["summary_order"]["refused"].as_str().unwrap().contains("not a standing claim"), "{w}");
}

fn two_claims() -> DispatchConfig {
    DispatchConfig { summary_claims: 2, ..Default::default() }
}

#[test]
fn a_question_that_is_not_of_change_never_sees_an_order() {
    for quality in [json!({}), json!({"temporal_summary":true,"summary_companions":true})] {
        let (_w, s, _, _) = four_reports(quality);
        let own = window(&dispatcher(false, two_claims(), None), &s);
        let with = window(&dispatcher(false, two_claims(), Some(Arc::new(Reversed))), &s);
        assert_eq!(own, with, "the same window, the prompt byte for byte, and nothing said of an order");
        assert!(with.get("summary_order").is_none(), "{with}");
    }
}

#[test]
fn an_order_that_gives_none_leaves_the_window_of_a_question_of_change_as_it_was() {
    let (_w, s, _, _) = four_reports(json!({"temporal_summary":true}));
    let own = window(&dispatcher(true, two_claims(), None), &s);
    let declined = window(&dispatcher(true, two_claims(), Some(Arc::new(Fixed { order: None, after: vec![] }))), &s);
    assert_eq!(own, declined);
}

#[test]
fn an_order_is_taken_for_a_question_of_change_and_the_cut_stays_the_kernels() {
    let (_w, s, _, claims) = four_reports(json!({}));
    let own = window(&dispatcher(true, two_claims(), None), &s);
    assert!(prompt(&own).contains(&claims[0].short()) && prompt(&own).contains(&claims[1].short()) && !prompt(&own).contains(&claims[3].short()), "{own}");
    let w = window(&dispatcher(true, two_claims(), Some(Arc::new(Reversed))), &s);
    let p = prompt(&w);
    assert!(p.contains(&claims[3].short()) && p.contains(&claims[2].short()), "the last two reports make the cut of two: {p}");
    assert!(!p.contains(&claims[0].short()) && !p.contains(&claims[1].short()), "{p}");
    assert!(p.contains("WINDOW: 2 of 4 relevant claims shown"), "{p}");
    assert_eq!(w["summary_order"], json!({"by":"supplied","ordered":4,"after":0}), "{w}");
    // one state, one list
    assert_eq!(w, window(&dispatcher(true, two_claims(), Some(Arc::new(Reversed))), &s));
}

#[test]
fn an_order_that_names_a_record_twice_or_one_that_is_no_chosen_standing_claim_is_refused_whole() {
    let (_w, mut s, quotes, claims) = four_reports(json!({}));
    let own = window(&dispatcher(true, two_claims(), None), &s);
    let refused = |s: &AuditState, own: &Value, order: &[RecordId], word: &str| {
        let w = window(&dispatcher(true, two_claims(), fixed(order, &[])), s);
        assert_eq!(prompt(&w), prompt(own), "the kernel's own window, byte for byte");
        assert_eq!(w["issued"], own["issued"]);
        assert_eq!(w["summary_order"]["by"], "kernel", "{w}");
        assert!(w["summary_order"]["refused"].as_str().unwrap().contains(word), "{w}");
    };
    refused(&s, &own, &[claims[3], claims[2], claims[3]], "twice");
    refused(&s, &own, &[claims[3], quotes[2]], &quotes[2].short());
    // a claim whose quote is withdrawn stands no more: an order that still names it is refused, and the window is the kernel's
    // own over what stands
    s.revoke_observation("owner", &quotes[3]).unwrap();
    let own = window(&dispatcher(true, two_claims(), None), &s);
    assert!(!prompt(&own).contains(&claims[3].short()), "{own}");
    refused(&s, &own, &[claims[3], claims[2]], &claims[3].short());
    // and one that names what stands is taken
    let w = window(&dispatcher(true, two_claims(), fixed(&[claims[2], claims[1]], &[])), &s);
    assert_eq!(w["summary_order"]["by"], "supplied", "{w}");
    assert!(prompt(&w).contains(&claims[2].short()) && !prompt(&w).contains(&claims[0].short()), "{w}");
}

#[test]
fn the_claims_shown_after_the_cut_take_no_room_of_the_cut() {
    let (_w, s, quotes, claims) = four_reports(json!({}));
    let order = [claims[3], claims[2], claims[1], claims[0]];
    let cut_only = window(&dispatcher(true, two_claims(), fixed(&order, &[])), &s);
    // room for it: the earlier claim comes with its quote after the cut, the pair is named, and WINDOW still counts the cut
    let w = window(&dispatcher(true, two_claims(), fixed(&order, &[(claims[0], claims[3])])), &s);
    let p = prompt(&w);
    for id in [claims[3], claims[2], claims[0], quotes[0]] {
        assert!(p.contains(&id.short()), "{} is shown: {p}", id.short());
    }
    assert!(!p.contains(&claims[1].short()), "{p}");
    assert!(p.contains("WINDOW: 2 of 4 relevant claims shown"), "{p}");
    assert!(p.contains(&format!("{} (report date 2026-10-01) and the later {} (report date 2026-10-04)", claims[0].short(), claims[3].short())), "{p}");
    assert_eq!(w["summary_order"], json!({"by":"supplied","ordered":4,"after":1}), "{w}");
    // no room for it: the cut is shown as without it, record for record
    let tight = DispatchConfig { summary_claims: 2, summary_records: 4, ..Default::default() };
    let w = window(&dispatcher(true, tight.clone(), fixed(&order, &[(claims[0], claims[3])])), &s);
    assert_eq!(w["issued"], cut_only["issued"], "{w}");
    assert_eq!(w["issued"], window(&dispatcher(true, tight, fixed(&order, &[])), &s)["issued"]);
    assert!(!prompt(&w).contains("and the later"), "{w}");
    assert_eq!(w["summary_order"]["after"], 0);
}

#[test]
fn a_temporal_window_describes_the_cut_without_counting_its_tail() {
    let (_w, s, _, claims) = four_reports(json!({"temporal_summary":true}));
    let order = [claims[3], claims[2], claims[1], claims[0]];
    let cut = window(&dispatcher(true, two_claims(), fixed(&order, &[])), &s);
    let extended = window(&dispatcher(true, two_claims(), fixed(&order, &[(claims[0], claims[3])])), &s);
    let window_line = |w: &Value| prompt(w).lines().find(|line| line.starts_with("WINDOW:")).unwrap().to_string();
    assert_eq!(window_line(&cut), window_line(&extended));
    assert!(extended["issued"].as_array().unwrap().contains(&json!(claims[0].short())));
    assert_eq!(extended["summary_order"]["after"], 1);
}

#[test]
fn an_earlier_partner_is_skipped_if_the_later_claim_does_not_fit_the_cut() {
    let (_w, mut s, quotes, claims) = four_reports(json!({}));
    let report = s.submit_records(
        "reader",
        "second",
        &Scope { docs: vec!["d3".into()], ..Default::default() },
        &[
            json!({"kind":"observe","local_id":"o","doc_id":"d3","exact_quote":"state 3.","terms":["reactor"]}),
            json!({"kind":"claim","local_id":"c","text":"Reactor at fourth date.","subject":"reactor","stance":"reported","based_on":[quotes[3].short(),"o"]}),
        ],
    );
    assert!(report.error.is_none(), "{report:?}");
    let later = report.accepted[1];
    let tight = DispatchConfig { summary_claims: 1, summary_records: 2, ..Default::default() };
    let basic = window(&dispatcher(true, tight.clone(), fixed(&[later], &[])), &s);
    let paired = window(&dispatcher(true, tight, fixed(&[later], &[(claims[0], later)])), &s);
    assert_eq!(paired["issued"], basic["issued"]);
    assert_eq!(prompt(&paired), prompt(&basic));
    assert_eq!(paired["summary_order"], json!({"by":"supplied","ordered":1,"after":0}));
}

#[test]
fn claims_after_the_cut_that_do_not_fit_the_rule_refuse_the_whole_order() {
    let (_w, s, quotes, claims) = four_reports(json!({}));
    let own = window(&dispatcher(true, two_claims(), None), &s);
    let order = [claims[3], claims[2], claims[1], claims[0]];
    for (after, word) in
        [((claims[2], claims[3]), "made the cut"), ((claims[0], claims[1]), "did not make the cut"), ((quotes[0], claims[3]), "not a standing claim")]
    {
        let w = window(&dispatcher(true, two_claims(), fixed(&order, &[after])), &s);
        assert_eq!(prompt(&w), prompt(&own), "{word}");
        assert!(w["summary_order"]["refused"].as_str().unwrap().contains(word), "{w}");
    }
    let w = window(&dispatcher(true, two_claims(), fixed(&order, &[(claims[0], claims[3]), (claims[0], claims[2])])), &s);
    assert!(w["summary_order"]["refused"].as_str().unwrap().contains("twice"), "{w}");
    // the claim shown after the cut is of an earlier report than the claim it goes with: the task names them so
    let w = window(&dispatcher(true, two_claims(), fixed(&[claims[0], claims[1]], &[(claims[3], claims[0])])), &s);
    assert_eq!(prompt(&w), prompt(&own));
    assert!(w["summary_order"]["refused"].as_str().unwrap().contains("earlier dated report"), "{w}");
}

/// Two small reports read to the end, with one claim about the topic: the next task is the summary. The quote and the claim.
fn ready_for_summary(d: &mut Dispatcher) -> (Wal, AuditState, RecordId, RecordId) {
    let w = wal("task");
    let docs = vec![("d1".to_string(), b"# First\nTopic A is reported.\n".to_vec()), ("d2".to_string(), b"# Second\nTopic B is reported.\n".to_vec())];
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "summary-order-task", sha256(b"summary-order-task")).unwrap();
    let r = s.submit_records(
        "reader",
        "seed",
        &Scope { docs: vec!["d1".into()], ..Default::default() },
        &[
            json!({"kind":"observe","local_id":"o","doc_id":"d1","exact_quote":"Topic A is reported.","terms":["topic"]}),
            json!({"kind":"claim","local_id":"c","text":"Topic A is reported.","subject":"topic","stance":"reported","based_on":["o"]}),
        ],
    );
    assert!(r.error.is_none(), "{:?}", r.error);
    for now in 0..4 {
        let t = d.acquire(&s, "w1", true, now);
        if t["kind"] != "EXTEND" {
            d.release(t["task_id"].as_str().unwrap(), "w1");
            break;
        }
        assert_eq!(d.submit(&mut s, t["task_id"].as_str().unwrap(), "w1", &[], now)["status"], "COMMITTED");
    }
    (w, s, r.accepted[0], r.accepted[1])
}

/// The checkpoint of the summary task of RQ1 after an answer from `quote`, with `order` set once the claim is known.
fn checkpoint_of_an_answer(order: impl Fn(RecordId) -> Arc<dyn SummaryOrder>) -> Value {
    let q = ResearchQuestion {
        id: "RQ1".into(),
        text: "What changed about the topic?".into(),
        about: vec!["topic".into()],
        stances: vec!["superseded".into()],
        ..Default::default()
    };
    let mut d = Dispatcher::new(DispatchConfig { section_bytes: 400, ..Default::default() }, vec![q]);
    let (_w, mut s, quote, claim) = ready_for_summary(&mut d);
    d.set_summary_order(order(claim));
    let t = d.acquire(&s, "sum", true, 10);
    assert_eq!(t["kind"], "SUMMARIZE", "{t}");
    let (task, p) = (t["task_id"].as_str().unwrap(), t["local_id_prefix"].as_str().unwrap());
    let r = d.submit(
        &mut s,
        task,
        "sum",
        &[
            json!({"kind":"claim","local_id":format!("{p}c1"),"text":"Topic A is reported.","subject":"topic","stance":"reported","based_on":[quote.short()]}),
            json!({"kind":"done","local_id":format!("{p}d1"),"rq_id":"RQ1","directive_id":task,"outcome":"answered","answer_ids":[format!("{p}c1")]}),
        ],
        11,
    );
    assert_eq!(r["status"], "COMMITTED", "{r}");
    s.checkpoint("task:rq:RQ1").expect("the checkpoint of the summary task")
}

#[test]
fn the_checkpoint_of_the_task_says_that_an_order_was_used_or_why_it_was_refused() {
    let used = checkpoint_of_an_answer(|claim| Arc::new(Fixed { order: Some(vec![claim]), after: vec![] }));
    assert_eq!(used["context"]["summary_order"], json!({"by":"supplied","ordered":1,"after":0}), "{used}");
    let refused = checkpoint_of_an_answer(|claim| Arc::new(Fixed { order: Some(vec![claim, claim]), after: vec![] }));
    assert_eq!(refused["context"]["summary_order"]["by"], "kernel", "{refused}");
    assert!(refused["context"]["summary_order"]["refused"].as_str().unwrap().contains("twice"), "{refused}");
    // and nothing of it where the order gave none: the checkpoint is the one of a dispatcher without an order
    let none = checkpoint_of_an_answer(|_| Arc::new(Fixed { order: None, after: vec![] }));
    assert!(none["context"].get("summary_order").is_none(), "{none}");
}
