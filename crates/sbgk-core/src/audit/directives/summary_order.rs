//! The order of the claims a summary answers from, as a point another crate may supply.
//!
//! A summary of a research question answers from the standing claims the kernel chose for it (`Dispatcher::summary_support`), best
//! first, cut at `DispatchConfig::summary_claims`. The kernel's own order spreads them over the documents, one of each document in
//! turn. A [`SummaryOrder`] set on a dispatcher (`Dispatcher::set_summary_order`) may give another order for a question of change
//! (one the question selects by a `supersedes` or `contradicts` relation or by the stance `superseded` or `refuted`), and may name
//! further standing claims to show after the ones that made the cut, each with the claim of the cut it goes with. Every other
//! question keeps the kernel's order, and so does a dispatcher without one: the code that runs is the code that ran before.
//!
//! What stays the kernel's: which claims are chosen, the claims that go first in a run with the time option, the cut, what a claim
//! brings with it into the window, the budget of records, and the line WINDOW of the task. The kernel takes nothing on trust: an
//! order that names a record which is not a chosen standing claim, or names one twice, is refused as a whole, the kernel's own
//! order is used, and the task's checkpoint says why (`summary_order`).

use crate::audit::{RecordId, RecordView};
use std::collections::{BTreeMap, BTreeSet};

/// A standing claim as an order sees it: the record, and what the kernel derives about it.
#[derive(Debug, Clone)]
pub struct SummaryClaim {
    pub record: RecordView,
    /// The document of the claim's first quote: what the kernel's own order spreads the claims over. Empty when it has none.
    pub document: String,
    /// The date of the report all its quotes come from; empty when they come from several reports or the report has no date.
    pub date: String,
    /// The kernel chose it for the question.
    pub chosen: bool,
    /// The kernel puts it before the others whatever the order (a run with the time option: an end of a standing link of
    /// change, a claim whose quotes come from reports of two or more dates).
    pub leading: bool,
    /// An end of a standing `contradicts` link.
    pub disputed: bool,
    /// The kernel's own reading of the claim's words: it says that something changed (the rule that makes a `reported` claim one
    /// of a question of change), and its text says that something ended or was replaced (the rule a later claim on the same
    /// words is taken by).
    pub states_change: bool,
    pub states_ending: bool,
}

/// What an order is asked about: one question of change, every standing claim of the run in the order of the journal, and the
/// claims of the question that fell.
#[derive(Debug)]
pub struct SummaryView<'a> {
    pub question: &'a str,
    pub claims: &'a [SummaryClaim],
    /// The claims that stand no more (a quote under them was withdrawn) and that the question would take by its own words if
    /// they stood, in the order of the journal; `chosen` and `leading` are false in them. None of them may be named in an
    /// order or after the cut: they are here so that an order can tell what stood where.
    pub fallen: &'a [SummaryClaim],
    /// How many claims make the cut (`DispatchConfig::summary_claims`).
    pub places: usize,
}

pub trait SummaryOrder: Send + Sync + std::fmt::Debug {
    /// The chosen claims of the question, best first, or `None` for the kernel's own order. A chosen claim it leaves out is not
    /// shown for its own sake.
    fn order(&self, view: &SummaryView) -> Option<Vec<RecordId>>;

    /// Standing claims to show after the claims that made the cut, where room is left: each with the claim of `support` it goes
    /// with, the claim of the earlier report first. Asked only when `order` gave an order. `support` is the cut as the kernel
    /// made it.
    fn after(&self, _view: &SummaryView, _support: &[RecordId]) -> Vec<(RecordId, RecordId)> {
        Vec::new()
    }
}

/// Why an order is not taken, or `None` when it may be: every id a chosen claim of the view, none twice.
pub(super) fn order_refusal(view: &SummaryView, order: &[RecordId]) -> Option<String> {
    let chosen: BTreeSet<RecordId> = view.claims.iter().filter(|c| c.chosen).map(|c| c.record.id).collect();
    let mut seen = BTreeSet::new();
    for id in order {
        if !chosen.contains(id) {
            return Some(format!("{} is not a standing claim chosen for the question", id.short()));
        }
        if !seen.insert(*id) {
            return Some(format!("{} is named twice", id.short()));
        }
    }
    None
}

/// Why the claims to show after the cut are not taken, or `None` when they may be: each a standing claim outside the cut, none
/// twice, each with a claim of the cut, and of a dated report earlier than that claim's (the task names the two as an earlier
/// and a later record).
pub(super) fn after_refusal(view: &SummaryView, support: &[RecordId], after: &[(RecordId, RecordId)]) -> Option<String> {
    let standing: BTreeMap<RecordId, &SummaryClaim> = view.claims.iter().map(|c| (c.record.id, c)).collect();
    let cut: BTreeSet<RecordId> = support.iter().copied().collect();
    let mut seen = BTreeSet::new();
    for (early, with) in after {
        let Some(claim) = standing.get(early) else {
            return Some(format!("{} is not a standing claim", early.short()));
        };
        let later = standing.get(with).map_or("", |c| c.date.as_str());
        if cut.contains(with) && (claim.date.is_empty() || later.is_empty() || claim.date.as_str() >= later) {
            return Some(format!("{} is not of an earlier dated report than {}", early.short(), with.short()));
        }
        if cut.contains(early) {
            return Some(format!("{} is among the claims that made the cut", early.short()));
        }
        if !seen.insert(*early) {
            return Some(format!("{} is named twice", early.short()));
        }
        if !cut.contains(with) {
            return Some(format!("{} goes with {}, which did not make the cut", early.short(), with.short()));
        }
    }
    None
}
