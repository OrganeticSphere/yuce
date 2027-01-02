"""Find one unambiguous, reversible quote in the original MCP wire bytes."""
import json


def _once(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _reject(value):
    raise ValueError("invalid JSON constant")


def wire_quote(raw: bytes, text: str) -> str:
    """Return the exact JSON string contents for one matching text response."""
    if not isinstance(text, str) or not text or not isinstance(raw, bytes):
        raise ValueError("expected raw bytes and nonempty text")
    text.encode("utf8")
    source = raw.decode("utf8")
    decoder = json.JSONDecoder(object_pairs_hook=_once, parse_constant=_reject)
    reply = decoder.decode(source)
    if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or "error" in reply
            or not isinstance(reply.get("result"), dict)
            or reply["result"].get("isError", False) is not False
            or reply["result"].get("content") != [{"type": "text", "text": text}]):
        raise ValueError("expected one matching text result")
    # Compare decoded tokens, retaining the original escape spellings.
    pos = 0
    hits = []
    while (start := source.find('"', pos)) >= 0:
        token, pos = decoder.raw_decode(source, start)
        if token == text:
            hits.append(source[start + 1:pos - 1])
    if len(hits) != 1 or source.count(hits[0]) != 1:
        raise ValueError("ambiguous span")
    if json.loads('"' + hits[0] + '"') != text:
        raise ValueError("lossy span")
    return hits[0]
