"""Public acceptance tests for SAML single sign on."""

from __future__ import annotations

import hashlib
import hmac
import time
import xml.etree.ElementTree as ElementTree

from samlgate import (
    STAGES,
    assertion_digest,
    check_audience,
    check_conditions,
    check_signature,
    compile_policy,
    decide,
    parse_response,
    profile,
    run_sso,
)

ISSUER = "https://idp.example"
ACS = "https://sp.example/acs"
AUDIENCE = "api://sp"
EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
UNSPEC = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
SECRET = "00112233445566778899aabbccddeeff"
NOW = 1700000000
NSP = "urn:oasis:names:tc:SAML:2.0:protocol"
NSA = "urn:oasis:names:tc:SAML:2.0:assertion"
NSD = "http://www.w3.org/2000/09/xmldsig#"


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def policy(**over):
    raw = {
        "issuer": ISSUER,
        "entity_id": "https://sp.example",
        "acs": ACS,
        "audience": AUDIENCE,
        "nameid_formats": [EMAIL, UNSPEC],
        "allow_roles": ["admin", "viewer"],
        "deny_roles": ["superuser"],
        "max_age": 300,
        "secret": SECRET,
        "clock": NOW,
    }
    raw.update(over)
    return {"service_provider": raw}


def assertion(
    aid="a1",
    subject="alice@example.com",
    fmt=EMAIL,
    not_before=NOW - 60,
    not_on_or_after=NOW + 120,
    audiences=(AUDIENCE,),
    roles=("admin",),
    session="sess-12345678",
    issuer=ISSUER,
):
    groups = "".join("<Audience>%s</Audience>" % item for item in audiences)
    attributes = "".join(
        '<Attribute Name="role"><AttributeValue>%s</AttributeValue></Attribute>' % item
        for item in roles
    )
    return (
        '<Assertion xmlns="%s" ID="%s">'
        "<Issuer>%s</Issuer>"
        '<Subject><NameID Format="%s">%s</NameID></Subject>'
        '<Conditions NotBefore="%s" NotOnOrAfter="%s"><AudienceRestriction>%s</AudienceRestriction></Conditions>'
        '<AuthnStatement SessionIndex="%s"/>'
        "<AttributeStatement>%s</AttributeStatement>"
        "</Assertion>"
    ) % (NSA, aid, issuer, fmt, subject, iso(not_before), iso(not_on_or_after), groups, session, attributes)


def signature(reference, digest, value):
    return (
        '<Signature xmlns="%s"><SignedInfo><Reference URI="%s">'
        "<DigestValue>%s</DigestValue></Reference></SignedInfo>"
        "<SignatureValue>%s</SignatureValue></Signature>"
    ) % (NSD, reference, digest, value)


def signed(body, secret=SECRET, reference="#a1", drop_value=False):
    digest = assertion_digest(ElementTree.fromstring(body))
    value = hmac.new(bytes.fromhex(secret), digest.encode("ascii"), hashlib.sha256).hexdigest()
    if drop_value:
        return signature(reference, digest, "")
    return signature(reference, digest, value)


def response(body, destination=ACS, in_response_to="req-1"):
    return '<Response xmlns="%s" Destination="%s" InResponseTo="%s">%s</Response>' % (
        NSP,
        destination,
        in_response_to,
        body,
    )


def test_hidden_wrapping_is_refused():
    decoy = assertion(subject="alice@example.com")
    forged = assertion(subject="mallory@example.com")
    document = response(decoy + forged + signed(decoy))
    state = run_sso(policy(), document, "req-1")
    assert state["state"] == "skipped"
    assert state["reason"] == "assertion_count"
    assert state["stages"] == list(STAGES[:2])


def test_audience_is_matched_as_a_whole_value():
    document = response(assertion(audiences=("api://sp.evil.com",)) + signed(assertion(audiences=("api://sp.evil.com",))))
    state = run_sso(policy(), document, "req-1")
    assert state["state"] == "skipped"
    assert state["reason"] == "bad_audience"


def test_expiry_boundary_belongs_to_the_past():
    document = response(assertion(not_on_or_after=NOW) + signed(assertion(not_on_or_after=NOW)))
    state = run_sso(policy(), document, "req-1")
    assert state["state"] == "skipped"
    assert state["reason"] == "expired"


def test_destination_must_be_this_service():
    body = assertion()
    document = response(body + signed(body), destination="https://sp.example/other")
    state = run_sso(policy(), document, "req-1")
    assert state["state"] == "skipped"
    assert state["reason"] == "bad_destination"


def test_signature_value_is_required():
    body = assertion()
    document = response(body + signed(body, drop_value=True))
    state = run_sso(policy(), document, "req-1")
    assert state["state"] == "skipped"
    assert state["reason"] == "bad_signature"