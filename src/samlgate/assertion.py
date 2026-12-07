"""SAML single sign on for a service provider.

Six ordered stages: policy, document, signature, conditions, audience, decision.
The signed element and the element that supplies the claims must be the same
element; anything else is a wrapping attack.
"""

from __future__ import annotations

import calendar
import hashlib
import hmac
import re
import time
import xml.etree.ElementTree as ElementTree

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "assertion_digest",
    "parse_response",
    "check_signature",
    "check_conditions",
    "check_audience",
    "decide",
    "run_sso",
)

ERROR = "invalid saml response"
STAGES = ("policy", "document", "signature", "conditions", "audience", "decision")
P = "{urn:oasis:names:tc:SAML:2.0:protocol}"
A = "{urn:oasis:names:tc:SAML:2.0:assertion}"
D = "{http://www.w3.org/2000/09/xmldsig#}"
ID = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
SESSION = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _stamp(value):
    if not isinstance(value, str):
        _fail()
    try:
        return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        _fail()


def _optional(value):
    """Return an optional attribute exactly as written, or None when absent."""
    if not isinstance(value, str) or not value or not value.isascii():
        return None
    return value


def assertion_digest(assertion):
    """Digest of one element subtree, in document order."""
    parts = []

    def walk(node):
        parts.append(node.tag)
        for key in sorted(node.attrib):
            parts.append(key + "=" + node.attrib[key])
        if node.text and node.text.strip():
            parts.append(node.text.strip())
        for child in node:
            walk(child)

    walk(assertion)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def profile():
    """Report the stage order, the identifier grammar and the role budget."""
    return {
        "stages": list(STAGES),
        "id_pattern": ID.pattern,
        "session_pattern": SESSION.pattern,
    }


def compile_policy(document):
    """Validate the service provider policy."""
    if not isinstance(document, dict) or set(document) != {"service_provider"}:
        _fail()
    raw = _exact(
        document["service_provider"],
        (
            "issuer",
            "entity_id",
            "acs",
            "audience",
            "nameid_formats",
            "allow_roles",
            "deny_roles",
            "max_age",
            "secret",
            "clock",
        ),
    )
    issuer = _text(raw["issuer"], 96)
    entity = _text(raw["entity_id"], 96)
    acs = _text(raw["acs"], 96)
    audience = _text(raw["audience"], 96)
    for value in (issuer, entity, acs):
        if not value.startswith("https://"):
            _fail()
    formats = []
    for item in _items(raw["nameid_formats"], 1, 3):
        text = _text(item, 96)
        if text in formats:
            _fail()
        formats.append(text)
    allow = []
    for item in _items(raw["allow_roles"], 1, 4):
        text = _text(item, 16)
        if text in allow:
            _fail()
        allow.append(text)
    deny = []
    for item in _items(raw["deny_roles"], 0, 4):
        text = _text(item, 16)
        if text in deny or text in allow:
            _fail()
        deny.append(text)
    secret = _text(raw["secret"], 64, 32)
    if any(char not in "0123456789abcdef" for char in secret):
        _fail()
    if len(secret) % 2:
        _fail()
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "entity_id": entity,
        "acs": acs,
        "audience": audience,
        "formats": formats,
        "allow": allow,
        "deny": deny,
        "max_age": _int(raw["max_age"], 60, 3600),
        "secret": secret,
        "clock": _int(raw["clock"], 0, 4102444800),
    }


def parse_response(policy, document):
    """Parse the response and locate the signed and the claim carrying element."""
    if policy.get("state") != "ready":
        return policy
    if not isinstance(document, str) or not document.isascii():
        _fail()
    if len(document) > 8192:
        _fail()
    if "<!DOCTYPE" in document or "<!ENTITY" in document:
        _fail()
    try:
        root = ElementTree.fromstring(document)
    except ElementTree.ParseError:
        _fail()
    if root.tag != P + "Response":
        _fail()
    destination = _optional(root.get("Destination"))
    response_to = _optional(root.get("InResponseTo"))
    assertions = list(root.iter(A + "Assertion"))
    if len(assertions) != 1:
        return _skip("document", "assertion_count")
    assertion = assertions[0]
    identifier = _text(assertion.get("ID"), 32)
    if ID.match(identifier) is None:
        _fail()
    signature = root.find(D + "Signature")
    reference = None
    digest = None
    value = None
    target = None
    references = 0
    if signature is not None:
        reference_nodes = list(signature.iter(D + "Reference"))
        references = len(reference_nodes)
        if references == 1:
            reference_node = reference_nodes[0]
            digest_node = reference_node.find(D + "DigestValue")
            reference = _optional(reference_node.get("URI"))
            if digest_node is not None and digest_node.text:
                digest = _text(digest_node.text, 64)
            if reference is not None and reference.startswith("#"):
                for candidate in assertions:
                    if "#" + (candidate.get("ID") or "") == reference:
                        target = candidate
                        break
        value_node = signature.find(D + "SignatureValue")
        if value_node is not None and value_node.text:
            value = _optional(value_node.text)
    issuer_node = assertion.find(A + "Issuer")
    issuer = _text(issuer_node.text, 96) if issuer_node is not None and issuer_node.text else None
    subject_node = assertion.find(A + "Subject/" + A + "NameID")
    subject = None
    nameid_format = None
    if subject_node is not None:
        subject = _text(subject_node.text, 128)
        nameid_format = _optional(subject_node.get("Format"))
    conditions = assertion.find(A + "Conditions")
    not_before = None
    not_on_or_after = None
    audiences = []
    if conditions is not None:
        if conditions.get("NotBefore") is not None:
            not_before = _stamp(conditions.get("NotBefore"))
        if conditions.get("NotOnOrAfter") is not None:
            not_on_or_after = _stamp(conditions.get("NotOnOrAfter"))
        for group in conditions.findall(A + "AudienceRestriction"):
            for entry in group.findall(A + "Audience"):
                if entry.text:
                    audiences.append(_text(entry.text, 96))
    session_node = assertion.find(A + "AuthnStatement")
    session = None
    if session_node is not None:
        session = session_node.get("SessionIndex")
    roles = []
    for statement in assertion.findall(A + "AttributeStatement"):
        for entry in statement.findall(A + "Attribute"):
            if entry.get("Name") != "role":
                continue
            for value_node in entry.findall(A + "AttributeValue"):
                if value_node.text:
                    roles.append(_text(value_node.text, 16))

    return {
        "state": "parsed",
        "stage": "document",
        "stages": list(STAGES[:2]),
        "issuer": policy["issuer"],
        "entity_id": policy["entity_id"],
        "acs": policy["acs"],
        "audience": policy["audience"],
        "formats": policy["formats"],
        "allow": policy["allow"],
        "deny": policy["deny"],
        "max_age": policy["max_age"],
        "secret": policy["secret"],
        "clock": policy["clock"],
        "assertion_id": identifier,
        "target": target,
        "references": references,
        "signature": signature is not None,
        "reference": reference,
        "digest": digest,
        "value": value,
        "destination": destination,
        "response_to": response_to,
        "subject": subject,
        "nameid_format": nameid_format,
        "not_before": not_before,
        "not_on_or_after": not_on_or_after,
        "audiences": audiences,
        "session": session,
        "assertion_issuer": issuer,
        "roles": roles,
    }


def check_signature(parsed):
    """Verify the digest reference, the digest and the signature value."""
    if parsed.get("state") != "parsed":
        return parsed
    if not parsed["signature"]:
        return _skip("signature", "unsigned")
    if parsed.get("references") != 1:
        return _skip("signature", "reference_mismatch")
    if parsed["reference"] != "#" + parsed["assertion_id"]:
        return _skip("signature", "reference_mismatch")
    if parsed["target"] is None or parsed["target"].get("ID") != parsed["assertion_id"]:
        return _skip("signature", "reference_mismatch")
    actual = assertion_digest(parsed["target"])
    if parsed["digest"] is None or not hmac.compare_digest(actual, parsed["digest"]):
        return _skip("signature", "digest_mismatch")
    if parsed["value"] is None:
        return _skip("signature", "bad_signature")
    expected = hmac.new(
        bytes.fromhex(parsed["secret"]), actual.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, parsed["value"]):
        return _skip("signature", "bad_signature")
    state = dict(parsed)
    state.update({"state": "verified", "stage": "signature", "stages": list(STAGES[:3])})
    return state


def check_conditions(verified):
    """Check issuer, the validity window and its width."""
    if verified.get("state") != "verified":
        return verified
    if verified["assertion_issuer"] is None or verified["assertion_issuer"] != verified["issuer"]:
        return _skip("conditions", "bad_issuer")
    now = verified["clock"]
    if verified["not_before"] is None or verified["not_on_or_after"] is None:
        return _skip("conditions", "missing_window")
    if now < verified["not_before"]:
        return _skip("conditions", "not_yet_valid")
    if now >= verified["not_on_or_after"]:
        return _skip("conditions", "expired")
    if verified["not_on_or_after"] - verified["not_before"] > verified["max_age"]:
        return _skip("conditions", "window_too_long")
    state = dict(verified)
    state.update({"state": "timely", "stage": "conditions", "stages": list(STAGES[:4])})
    return state


def check_audience(timely):
    """Check audience, destination, response correlation and subject format."""
    if timely.get("state") != "timely":
        return timely
    if timely["audience"] not in timely["audiences"]:
        return _skip("audience", "bad_audience")
    if timely["destination"] is None or timely["destination"] != timely["acs"]:
        return _skip("audience", "bad_destination")
    if timely["response_to"] is None or timely["response_to"] != timely.get("request_id"):
        return _skip("audience", "bad_response_to")
    if timely["nameid_format"] is None or timely["nameid_format"] not in timely["formats"]:
        return _skip("audience", "bad_nameid_format")
    state = dict(timely)
    state.update({"state": "targeted", "stage": "audience", "stages": list(STAGES[:5])})
    return state


def decide(targeted):
    """Map attributes to exactly one allowed role and mint the session."""
    if targeted.get("state") != "targeted":
        return targeted
    roles = targeted["roles"]
    denied = [role for role in roles if role in targeted["deny"]]
    if denied:
        return _skip("decision", "role_denied")
    granted = [role for role in roles if role in targeted["allow"]]
    if not granted:
        return _skip("decision", "role_missing")
    session = targeted["session"]
    if not isinstance(session, str) or SESSION.match(session) is None:
        return _skip("decision", "bad_session")
    if targeted["subject"] is None:
        return _skip("decision", "bad_subject")
    material = "|".join(
        [targeted["issuer"], targeted["subject"], targeted["assertion_id"], session, sorted(granted)[0]]
    )
    return {
        "state": "authenticated",
        "stage": "decision",
        "stages": list(STAGES),
        "allowed": True,
        "subject": targeted["subject"],
        "role": sorted(granted)[0],
        "session": session,
        "audience": targeted["audience"],
        "handle": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_sso(document, response, request_id):
    """Drive policy, document, signature, conditions, audience and decision."""
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        parsed = parse_response(policy, response)
    except (ValueError, TypeError, AttributeError):
        return _reject("document", "malformed_document")
    if parsed.get("state") != "parsed":
        return parsed
    parsed = dict(parsed, request_id=request_id)
    try:
        verified = check_signature(parsed)
    except (ValueError, TypeError, KeyError):
        return _reject("signature", "malformed_signature")
    if verified.get("state") != "verified":
        return verified
    try:
        timely = check_conditions(verified)
    except (ValueError, TypeError, KeyError):
        return _reject("conditions", "malformed_conditions")
    if timely.get("state") != "timely":
        return timely
    try:
        targeted = check_audience(timely)
    except (ValueError, TypeError, KeyError):
        return _reject("audience", "malformed_audience")
    if targeted.get("state") != "targeted":
        return targeted
    try:
        return decide(targeted)
    except (ValueError, TypeError, KeyError):
        return _reject("decision", "malformed_decision")