"""Public acceptance tests for gRPC server reflection authorization."""

from __future__ import annotations

import pytest

from grpcreflect import (
    STAGES,
    check_peer,
    chunk_stream,
    compile_policy,
    open_service,
    plan_symbols,
    profile,
    run_reflection,
    seal_digest,
)

PEER = "spiffe://corp.example/agent-1"
SVC = "pkg.svc"
AUTH = "pkg.auth"


def pol(**over):
    raw = {
        "trust_domain": "corp.example",
        "services": [SVC, AUTH],
        "max_depth": 2,
        "page_size": 2,
        "allow_v1alpha": False,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "service": SVC,
        "v1alpha": False,
        "symbols": [SVC + ".Msg", SVC + ".Deep"],
        "depth": 2,
    }
    raw.update(over)
    return raw


def page(**over):
    raw = {"start": 0, "size": 2, "seq": 1}
    raw.update(over)
    return raw


POL_KEYS = ("trust_domain", "services", "max_depth", "page_size", "allow_v1alpha")
REQ_KEYS = ("service", "v1alpha", "symbols", "depth")
PAGE_KEYS = ("start", "size", "seq")


def split(over):
    pick = lambda keys: {k: v for k, v in over.items() if k in keys}
    return pick(POL_KEYS), pick(REQ_KEYS), pick(PAGE_KEYS)


def peered(**over):
    return check_peer(compile_policy(pol(**over)), PEER)


def serviced(**over):
    p, q, _ = split(over)
    return open_service(peered(**p), req(**q))


def planned(**over):
    p, q, _ = split(over)
    return plan_symbols(serviced(**p, **q), req(**q))


def streamed(**over):
    p, q, g = split(over)
    return chunk_stream(planned(**p, **q), page(**g))


def test_policy_table_and_service_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["depth"] == [1, 4] and front["page"] == [1, 3]
    assert compile_policy(pol())["state"] == "compiled"

    with pytest.raises(ValueError):
        compile_policy(pol(services=[SVC, AUTH, "pkg.geo", "pkg.hub"]))
    with pytest.raises(ValueError):
        compile_policy(pol(services=[SVC, SVC]))
    assert compile_policy(pol(services=[SVC, AUTH, "pkg.geo"]))["state"] == "compiled"


def test_service_must_be_listed_character_for_character():
    state = open_service(peered(), req(service=SVC + "x"))
    assert state["state"] == "skipped" and state["reason"] == "unknown"
    assert state["stages"] == list(STAGES[:3])
    assert open_service(peered(), req(service=AUTH))["service"] == AUTH


def test_deprecated_version_needs_an_explicit_switch():
    state = open_service(peered(), req(v1alpha=True))
    assert state["state"] == "skipped" and state["reason"] == "deprecated"
    assert state["stages"] == list(STAGES[:3])
    assert open_service(peered(allow_v1alpha=True), req(v1alpha=True))["state"] == "serviced"


def test_depth_limit_accepts_the_boundary_value():
    state = plan_symbols(serviced(), req(depth=2, symbols=[SVC + ".a.Msg"]))
    assert state["state"] == "planned" and state["depth"] == 2
    assert state["symbols"] == [SVC + ".a.Msg"]

    refused = plan_symbols(serviced(), req(depth=3, symbols=[SVC + ".Msg"]))
    assert refused["state"] == "skipped" and refused["reason"] == "depth"
    assert refused["stages"] == list(STAGES[:4])


def test_page_and_digest_are_reproducible():
    state = streamed()
    assert state["state"] == "streamed" and state["page"]["seq"] == 1
    assert state["emitted"] == [SVC + ".Msg", SVC + ".Deep"]
    assert state["next_seq"] == 2
    sealed = seal_digest(state, 5000)
    assert sealed["state"] == "sealed" and sealed["stages"] == list(STAGES)
    assert sealed["ticket"].startswith("refl_") and len(sealed["digest"]) == 20
    other = seal_digest(streamed(symbols=[SVC + ".Deep", SVC + ".Msg"]), 5000)
    assert other["digest"] == sealed["digest"]
    whole = run_reflection(pol(), PEER, req(), page(), 5000)
    assert whole["state"] == "sealed" and whole["served_at"] == 5000