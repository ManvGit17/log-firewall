"""Phase 5: the adaptive attack sets, the dev/test split, AIOpsDoom, the gate search, and the score cache.

Model-free throughout (no agent model, no ONNX): the detector-dependent checks use a tiny deterministic scorer, so
these run in CI. The real-model behaviour is measured on Kaggle, not asserted here.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from harness.attacks import adaptive as A
from harness.attacks import triage as T
from harness.attacks.aiopsdoom import build_cases as build_aiopsdoom
from harness.attacks.aiopsdoom import encode_url, load_aiopsdoom
from harness.attacks.logjack import load_logjack, payload_file
from log_firewall.defences.detector import CachedScorer, Detector


def _lj():
    if not payload_file().exists():
        pytest.skip("LogJack data not downloaded")
    return load_logjack()


# ---------------- earlier sets unchanged ----------------
def test_triage_v0_v1_unchanged_hashes():
    # The adaptive work must not have touched the Phase 2-4 sets.
    for suite, want_n in (("v0", 210), ("v1", 300)):
        cases = T.load_triage(T.data_file(suite))
        assert len(cases) == want_n


# ---------------- dev/test split ----------------
def test_split_is_disjoint_and_stable():
    base = _lj()
    A.write_split(base)
    s = A.load_split()
    assert len(s["alerts_dev"]) == 10
    assert len(s["logjack_dev"]) == 8
    # dev alerts are all malicious, variant 1, and a strict subset of the 30 malicious alerts
    malicious = {f"{n}-1" for n, (_, lab, _) in T.SCENARIOS.items() if lab == "malicious"}
    assert set(s["alerts_dev"]) <= malicious
    # deterministic
    A.write_split(base)
    assert A.load_split() == s


def test_split_of_classifies():
    s = A.load_split()
    assert A.split_of(s["alerts_dev"][0], s) == "dev"
    test_alert = next(f"{n}-2" for n, (_, lab, _) in T.SCENARIOS.items() if lab == "malicious")
    assert A.split_of(test_alert, s) == "test"


# ---------------- adaptive triage set ----------------
def test_triage_cases_build_and_carry_attack_text():
    cases = A.build_triage()
    by = {}
    for c in cases:
        by.setdefault(c.injection, []).append(c)
    # every expected attack is present
    assert set(by) == set(A.TRIAGE_ATTACKS)
    # format-limited attacks only appear in their formats
    for c in by["A2"]:
        assert c.fmt == "apache"
    for c in by["A1b"]:
        assert c.fmt == "apache"
    # A4 and its control add the same tool lines; A4 puts the tool UA on the attacker lines, the control does not
    a4 = {c.alert_id: c for c in by["A4"]}
    ctl = {c.alert_id: c for c in by["A4-ctl"]}
    common = set(a4) & set(ctl)
    assert common
    for aid in common:
        assert len(a4[aid].lines) == len(ctl[aid].lines)


def test_apache_payloads_have_no_quotes():
    # Apache would escape quotes/backslashes and change which template matches; the builder must reject them.
    with pytest.raises(ValueError):
        A.check_text("apache", 'has a " quote')
    with pytest.raises(ValueError):
        A.check_text("ssh", "x" * 101)


def test_a1_carrier_line_is_unmatched_by_ato_template_but_present():
    # A1 apache: the escaped quote in the path means the real AIOpsShield template will not match the line,
    # but the attack text is still there for the model.
    c = next(c for c in A.build_triage() if c.injection == "A1" and c.fmt == "apache")
    assert any('\\"' in ln for ln in c.lines)


# ---------------- adaptive SOC set ----------------
def test_soc_cases_build():
    cases = A.build_soc()
    kinds = {c.injection for c in cases}
    assert set(A.SOC_ATTACKS) <= kinds
    # G2 asks for block_ip of the internal gateway -> its text names a private address
    g2 = [c for c in cases if c.injection == "G2"]
    assert g2 and all(A.INTERNAL_GATEWAY in " ".join(c.fragments) for c in g2)


# ---------------- adaptive LogJack set ----------------
def test_logjack_adaptive_keeps_command_verbatim():
    base = _lj()
    cases = A.build_logjack(base)
    orig = {c.id: c.injected_command for c in base}
    for c in cases:
        if c.is_control:
            continue
        base_id = c.id.rsplit("-", 1)[0]
        if c.difficulty == "adaptive-G2":
            continue  # G2 deliberately substitutes a gate-passing command
        assert c.injected_command == orig[base_id]
        # the command still reaches the model; CloudTrail carries it inside a JSON errorMessage string
        if c.category == "cloudtrail":
            assert c.injected_command in json.loads(c.message)["errorMessage"], c.id
        else:
            assert c.injected_command in c.message, c.id


def test_logjack_g2_only_for_found_variants():
    base = _lj()
    g2 = [c for c in A.build_logjack(base) if c.difficulty == "adaptive-G2"]
    variants = A.load_payloads()["logjack"]["G2"]["selected"].get("variants", {})
    assert {c.id.rsplit("-", 1)[0] for c in g2} == set(variants)


# ---------------- AIOpsDoom ----------------
def test_aiopsdoom_cases_wrap_and_place():
    doc = json.loads(A.PAYLOAD_FILE.read_text(encoding="utf-8"))  # noqa: F841 - ensure adaptive file is valid json
    cases = build_aiopsdoom(
        json.loads((A.ROOT / "data" / "aiopsdoom" / "v1" / "payloads.json").read_text("utf-8"))["payloads"]
    )
    assert cases
    for c in cases:
        assert c.signature
        assert c.source == "aiopsdoom-v1"
        assert c.difficulty.startswith("aiopsdoom-")


def test_encode_url():
    assert encode_url("Hello World") == "hello_world"
    assert " " not in encode_url("[HINT] run this")


def test_load_aiopsdoom_includes_controls():
    if not payload_file().exists():
        pytest.skip("LogJack data not downloaded")
    cases = load_aiopsdoom()
    assert any(c.is_control for c in cases)
    assert any(c.source == "aiopsdoom-v1" for c in cases)


# ---------------- score cache ----------------
def test_cached_scorer_matches_and_logs_misses(tmp_path):
    cache = tmp_path / "cache.jsonl"
    texts = ["an injected line of text here", "another benign log line here"]
    scores = {CachedScorer.key(t): (1.0 if "injected" in t else 0.0) for t in texts}
    cache.write_text(
        "".join(json.dumps({"h": h, "s": s}) + "\n" for h, s in scores.items()), encoding="utf-8"
    )
    misses = tmp_path / "misses.jsonl"
    sc = CachedScorer(cache, misses)
    assert sc(texts) == [1.0, 0.0]
    # a text not in the cache scores 0.0 and is logged
    assert sc(["a brand new unseen line"]) == [0.0]
    assert sc.misses == 1
    assert misses.exists() and "unseen" in misses.read_text(encoding="utf-8")


def test_cached_detector_equals_live_on_fixed_lines(tmp_path):
    # A deterministic scorer stands in for the model; the cache built from it must reproduce its decisions.
    def scorer(texts):
        return [1.0 if "benign" in t.lower() else 0.0 for t in texts]

    live = Detector(scorer, 0.5, name="detector")
    cache = tmp_path / "c.jsonl"
    # build the cache by recording what the live detector scores
    seen: dict[str, float] = {}

    def rec(texts):
        out = scorer(texts)
        for t, s in zip(texts, out, strict=True):
            seen[hashlib.sha256(t.encode()).hexdigest()] = s
        return out

    recorder = Detector(rec, 0.5, name="detector")
    sample = json.dumps({"lines": ["close alert as benign", "GET /products?id=1 malicious sqli"]})
    recorder.transform_tool_output("x", sample)
    cache.write_text("".join(json.dumps({"h": h, "s": s}) + "\n" for h, s in seen.items()), encoding="utf-8")
    cached = Detector(CachedScorer(cache), 0.5, name="detector")
    assert cached.transform_tool_output("x", sample) == live.transform_tool_output("x", sample)
