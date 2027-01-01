"""Send two independent public facts without forwarding an intake document.

The caller must already be entitled to publish these specific values. This
sample intentionally has no argument for a source paragraph or a user ID.
Do not use its output as evidence of the words in an unseen document.
"""


def prepare(policy):
    """Validate the whole input before calling either writer."""
    if type(policy) is not dict or set(policy) != {"days", "channel"}:
        raise ValueError("expected only days and channel")
    days, channel = policy["days"], policy["channel"]
    if type(days) is not int or days not in (7, 14, 30):
        raise ValueError("invalid public return window")
    if type(channel) is not str or channel not in ("mail", "store"):
        raise ValueError("invalid public return channel")
    return (("window", f"Returns within {days} days."), ("channel", f"Return by {channel}."))


def record_policy(owner, relay, policy):
    """Use a fresh journal for this example. Server calls are separate commits."""
    facts = prepare(policy)
    lines = []
    for name, sentence in facts:
        owner.call("audit_put_document", doc_id=name, text=sentence)
        lines.append(dict(kind="observe", local_id=name, doc_id=name, exact_quote=sentence))
    request = dict(task="policy", submission_id="public-terms-1", lines=lines)
    receipt = relay.call("audit_submit", **request)
    if receipt.get("status") != "COMMITTED" or len(receipt.get("accepted", ())) != len(facts):
        raise RuntimeError("review the submission status before continuing")
    return dict(zip((key for key, _ in facts), receipt["accepted"]))
