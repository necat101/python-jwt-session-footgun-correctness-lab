#!/usr/bin/env python3
"""
run_lab.py — JWT/session footgun methods.
Correctness before speed. Toy tokens only. NOT production auth.
"""
import json
import platform
import sys
import time
import tracemalloc
import base64
import hmac
import hashlib
from pathlib import Path

CASE_FILE = Path("cases/cases.jsonl")
OUT_DIR = Path("results")
OUT_JSONL = OUT_DIR / "results.jsonl"
OUT_MD = Path("RESULTS.md")

TOY_SECRET = b"toy_fake_secret_do_not_use_in_prod_42"
FROZEN_TIME = 1700000000
LEEWAY_S = 30

REVOKED_JTIS = {"revoked_jti_123"}
SESSION_STORE = {
    "sess_valid_abc": {"user": "alice", "active": True},
    "sess_revoked_xyz": {"user": "bob", "active": False},
}
SERVER_USER_STATE = {
    "alice": {"role": "admin"},
    "bob": {"role": "user"},
}

def b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

# --- Methods ---

def method_b64url_decode_only_baseline(case):
    token = case.get("token")
    if not token:
        return {"skipped": True, "reason": "no token (opaque session case)"}
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {"ok": False, "error": "wrong segments"}
        h = b64url_decode(parts[0])
        p = b64url_decode(parts[1])
        header = json.loads(h)
        payload = json.loads(p)
        return {"ok": True, "decoded": True, "header": header, "payload": payload}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def method_strict_hs256_hmac_verifier(case):
    token = case.get("token")
    if not token:
        return {"skipped": True, "reason": "no token"}
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {"ok": False, "error": "wrong segment count"}
        h_b64, p_b64, sig_b64 = parts
        header = json.loads(b64url_decode(h_b64))
        payload = json.loads(b64url_decode(p_b64))
        alg = header.get("alg")
        if alg != "HS256":
            return {"ok": True, "verified": False, "reason": f"alg {alg!r} not HS256"}
        if not sig_b64:
            return {"ok": True, "verified": False, "reason": "empty signature"}
        signing_input = f"{h_b64}.{p_b64}".encode()
        expected_sig = hmac.new(TOY_SECRET, signing_input, hashlib.sha256).digest()
        try:
            actual_sig = b64url_decode(sig_b64)
        except Exception:
            return {"ok": True, "verified": False, "reason": "bad sig b64"}
        verified = hmac.compare_digest(expected_sig, actual_sig)
        return {"ok": True, "verified": verified, "header": header, "payload": payload}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def method_claims_exp_nbf_iat_validator(case):
    # First decode + verify signature (strict)
    v = method_strict_hs256_hmac_verifier(case)
    if v.get("skipped"):
        return v
    if not v.get("ok"):
        return v
    if not v.get("verified"):
        return {"ok": True, "claims_ok": False, "reason": "signature not verified"}
    payload = v.get("payload", {})
    now = FROZEN_TIME
    exp = payload.get("exp")
    nbf = payload.get("nbf")
    iat = payload.get("iat")
    if exp is not None and now > exp + LEEWAY_S:
        return {"ok": True, "claims_ok": False, "reason": "expired"}
    if nbf is not None and now < nbf - LEEWAY_S:
        return {"ok": True, "claims_ok": False, "reason": "nbf future"}
    if iat is not None and now < iat - LEEWAY_S:
        return {"ok": True, "claims_ok": False, "reason": "iat future"}
    return {"ok": True, "claims_ok": True, "payload": payload}

def method_claims_aud_iss_validator(case):
    v = method_strict_hs256_hmac_verifier(case)
    if v.get("skipped"):
        return v
    if not v.get("ok") or not v.get("verified"):
        return {"ok": True, "aud_iss_ok": False, "reason": "not verified"}
    payload = v.get("payload", {})
    aud = payload.get("aud")
    iss = payload.get("iss")
    # expected aud/iss
    expected_aud = "myapp"
    expected_iss = "https://auth.example"
    aud_ok = True
    iss_ok = True
    if aud is not None:
        if isinstance(aud, list):
            aud_ok = expected_aud in aud
        else:
            aud_ok = (aud == expected_aud)
    if iss is not None:
        iss_ok = (iss == expected_iss)
    ok = aud_ok and iss_ok
    return {"ok": True, "aud_iss_ok": ok, "aud_ok": aud_ok, "iss_ok": iss_ok, "aud": aud, "iss": iss}

def method_revocation_list_jti_check(case):
    v = method_strict_hs256_hmac_verifier(case)
    if v.get("skipped"):
        # opaque session case — skip
        if case.get("session_id"):
            return {"skipped": True, "reason": "opaque session, not JWT"}
        return v
    if not v.get("ok") or not v.get("verified"):
        return {"ok": True, "revoked": None, "reason": "not verified"}
    payload = v.get("payload", {})
    jti = payload.get("jti")
    if jti is None:
        return {"ok": True, "revoked": None, "reason": "no jti"}
    revoked = jti in REVOKED_JTIS
    return {"ok": True, "revoked": revoked, "jti": jti}

def method_opaque_session_lookup_baseline(case):
    session_id = case.get("session_id")
    if not session_id:
        return {"skipped": True, "reason": "not opaque session case"}
    rec = SESSION_STORE.get(session_id)
    if rec is None:
        return {"ok": True, "found": False}
    return {"ok": True, "found": True, "active": rec.get("active", False), "user": rec.get("user")}

def method_stale_claims_vs_server_state_demo(case):
    v = method_strict_hs256_hmac_verifier(case)
    if v.get("skipped"):
        return v
    if not v.get("ok") or not v.get("verified"):
        return {"ok": True, "stale": None, "reason": "not verified"}
    payload = v.get("payload", {})
    sub = payload.get("sub")
    token_role = payload.get("role")
    if not sub or not token_role:
        return {"skipped": True, "reason": "no role claim"}
    # Use per-case server_role override if present, otherwise SERVER_USER_STATE
    server_role_override = case.get("server_role")
    if server_role_override is not None:
        server_role = server_role_override
    else:
        server_rec = SERVER_USER_STATE.get(sub)
        if not server_rec:
            return {"skipped": True, "reason": "user not in server state"}
        server_role = server_rec.get("role")
    stale = (token_role != server_role)
    return {"ok": True, "stale": stale, "token_role": token_role, "server_role": server_role, "sub": sub}

def method_naive_decode_without_verify(case):
    token = case.get("token")
    if not token:
        return {"skipped": True, "reason": "no token"}
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {"ok": False, "error": "segments"}
        payload = json.loads(b64url_decode(parts[1]))
        # naive: trust payload without verifying signature
        return {"ok": True, "decoded": True, "payload": payload, "verified": False, "naive": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def method_naive_alg_none_acceptor(case):
    token = case.get("token")
    if not token:
        return {"skipped": True, "reason": "no token"}
    try:
        parts = token.split(".")
        h = json.loads(b64url_decode(parts[0]))
        p = json.loads(b64url_decode(parts[1])) if len(parts) > 1 else {}
        alg = h.get("alg")
        # naive: accept alg none
        if alg == "none":
            return {"ok": True, "verified": True, "naive_accept_none": True, "payload": p}
        # otherwise try normal verify
        v = method_strict_hs256_hmac_verifier(case)
        return v
    except Exception as e:
        return {"ok": False, "error": str(e)}

def method_naive_signature_string_compare(case):
    token = case.get("token")
    if not token:
        return {"skipped": True, "reason": "no token"}
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {"ok": False, "error": "segments"}
        h_b64, p_b64, sig_b64 = parts
        header = json.loads(b64url_decode(h_b64))
        if header.get("alg") != "HS256":
            return {"ok": True, "verified": False}
        signing_input = f"{h_b64}.{p_b64}".encode()
        expected_sig = hmac.new(TOY_SECRET, signing_input, hashlib.sha256).digest()
        import base64 as b64m
        expected_b64 = b64m.urlsafe_b64encode(expected_sig).rstrip(b"=").decode()
        # naive string == instead of hmac.compare_digest
        verified = (expected_b64 == sig_b64)
        return {"ok": True, "verified": verified, "naive_compare": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}

METHODS = [
    ("b64url_decode_only_baseline", method_b64url_decode_only_baseline, "decode"),
    ("strict_hs256_hmac_verifier", method_strict_hs256_hmac_verifier, "verify"),
    ("claims_exp_nbf_iat_validator", method_claims_exp_nbf_iat_validator, "claims-time"),
    ("claims_aud_iss_validator", method_claims_aud_iss_validator, "claims-aud-iss"),
    ("revocation_list_jti_check", method_revocation_list_jti_check, "revocation"),
    ("opaque_session_lookup_baseline", method_opaque_session_lookup_baseline, "opaque-session"),
    ("stale_claims_vs_server_state_demo", method_stale_claims_vs_server_state_demo, "stale-claims"),
    ("naive_decode_without_verify", method_naive_decode_without_verify, "naive-decode"),
    ("naive_alg_none_acceptor", method_naive_alg_none_acceptor, "naive-alg-none"),
    ("naive_signature_string_compare", method_naive_signature_string_compare, "naive-sig-compare"),
]

def check_correctness(method_name, case, actual):
    expected = case.get("expected", {})
    category = case["category"]

    if actual.get("skipped"):
        return None, None, False

    if not actual.get("ok", True):
        # decode errors expected for malformed cases?
        if expected.get("expect_decode_error"):
            return True, None, False
        return False, actual.get("error", "error"), False

    # b64url_decode_only_baseline
    if method_name == "b64url_decode_only_baseline":
        if expected.get("expect_decode_error"):
            return False, "decode should have failed", False
        if actual.get("decoded"):
            return True, None, False
        return False, "decode failed", False

    # strict_hs256_hmac_verifier
    if method_name == "strict_hs256_hmac_verifier":
        exp_verify = expected.get("expect_verify")
        if exp_verify is None:
            return True, None, False
        act_verify = actual.get("verified", False)
        if act_verify == exp_verify:
            return True, None, False
        return False, f"verify mismatch got {act_verify} expected {exp_verify}", False

    # claims_exp_nbf_iat_validator
    if method_name == "claims_exp_nbf_iat_validator":
        exp_claims = expected.get("expect_claims_ok")
        # If signature verification is expected to fail, claims validation failing is correct
        exp_verify = expected.get("expect_verify")
        if exp_verify is False:
            exp_claims = False
        if exp_claims is None:
            # skip if case not about expiry
            if category != "claims_expiry" and "exp" not in str(case.get("payload", {})):
                return None, "not claims_expiry case", False
            exp_claims = True
        act_claims = actual.get("claims_ok", False)
        if act_claims == exp_claims:
            return True, None, False
        return False, f"claims_ok mismatch got {act_claims} expected {exp_claims}", False

    # claims_aud_iss_validator
    if method_name == "claims_aud_iss_validator":
        exp_aud_ok = expected.get("expect_aud_ok")
        exp_iss_ok = expected.get("expect_iss_ok")
        if exp_aud_ok is None and exp_iss_ok is None:
            return None, "no aud/iss expectation", False
        act_aud_ok = actual.get("aud_ok", True)
        act_iss_ok = actual.get("iss_ok", True)
        if exp_aud_ok is not None and act_aud_ok != exp_aud_ok:
            return False, f"aud_ok mismatch", False
        if exp_iss_ok is not None and act_iss_ok != exp_iss_ok:
            return False, f"iss_ok mismatch", False
        return True, None, False

    # revocation_list_jti_check
    if method_name == "revocation_list_jti_check":
        exp_revoked = expected.get("expect_revoked")
        if exp_revoked is None:
            # skip cases without jti expectation
            if case["category"] != "revocation":
                return None, "not revocation case", False
        act_revoked = actual.get("revoked")
        if act_revoked == exp_revoked:
            return True, None, False
        return False, f"revoked mismatch got {act_revoked} expected {exp_revoked}", False

    # opaque_session_lookup_baseline
    if method_name == "opaque_session_lookup_baseline":
        exp_found = expected.get("expect_session_found")
        if exp_found is None:
            return None, "not opaque session case", False
        act_found = actual.get("found", False)
        if act_found != exp_found:
            return False, f"found mismatch", False
        exp_active = expected.get("expect_session_active")
        if exp_active is not None:
            act_active = actual.get("active")
            if act_active != exp_active:
                return False, f"active mismatch", False
        return True, None, False

    # stale_claims_vs_server_state_demo
    if method_name == "stale_claims_vs_server_state_demo":
        exp_stale = expected.get("expect_stale")
        if exp_stale is None:
            return None, "no stale expectation", False
        act_stale = actual.get("stale")
        if act_stale == exp_stale:
            return True, None, False
        return False, f"stale mismatch", False

    # naive_decode_without_verify
    if method_name == "naive_decode_without_verify":
        # naive method trusts decode without verifying — it WILL decode tampered tokens
        # Check if this case is a tamper/bad_signature case
        is_bad = case["category"] in {"bad_signature", "alg_none", "naive_negative"} or expected.get("expect_tampered") or expected.get("expect_verify") is False
        if actual.get("decoded"):
            if is_bad:
                # naive method "succeeded" on a bad token — this is the footgun, count as expected failure
                return False, "naive trust without verify", True
            return True, None, False
        return False, "decode failed", False

    # naive_alg_none_acceptor
    if method_name == "naive_alg_none_acceptor":
        exp_verify = expected.get("expect_verify", True)
        act_verify = actual.get("verified", False)
        naive_accept = actual.get("naive_accept_none", False)
        if naive_accept:
            # naive method accepted alg none — footgun
            return False, "naive accepted alg none", True
        if act_verify == exp_verify:
            return True, None, False
        # if mismatch but case is alg_none, mark expected
        if expected.get("expect_alg_none_reject"):
            return False, "alg none accepted", True
        return False, f"verify mismatch", False

    # naive_signature_string_compare
    if method_name == "naive_signature_string_compare":
        exp_verify = expected.get("expect_verify")
        if exp_verify is None:
            return None, "no verify expectation", False
        act_verify = actual.get("verified", False)
        # naive string compare should still get the right answer functionally, just with timing caveat
        if act_verify == exp_verify:
            return True, None, False
        return False, "sig mismatch", False

    return True, None, False

def main():
    tracemalloc.start()
    start_all = time.perf_counter()

    with CASE_FILE.open(encoding="utf-8") as f:
        cases = [json.loads(line) for line in f]

    OUT_DIR.mkdir(exist_ok=True)
    rows = []

    for case in cases:
        for method_name, fn, kind in METHODS:
            t0 = time.perf_counter()
            try:
                actual = fn(case)
                success = True
            except Exception as e:
                actual = {"ok": False, "error": str(e)}
                success = False
            elapsed = time.perf_counter() - t0

            passed, fail_reason, expected_failure = check_correctness(method_name, case, actual)
            output_str = json.dumps(actual, ensure_ascii=False, default=str)
            token_len = len(case.get("token") or case.get("session_id") or "")
            row = {
                "method": method_name, "kind": kind,
                "case_id": case["case_id"], "category": case["category"],
                "token_len": token_len,
                "passed": passed, "fail_reason": fail_reason,
                "expected_failure": expected_failure,
                "success": success,
                "output_chars": len(output_str),
                "elapsed_s": elapsed,
            }
            rows.append(row)

    total_elapsed = time.perf_counter() - start_all
    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    with OUT_JSONL.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    def summarize(method):
        rs = [r for r in rows if r["method"] == method]
        passed = sum(1 for r in rs if r["passed"] is True)
        failed = sum(1 for r in rs if r["passed"] is False)
        skipped = sum(1 for r in rs if r["passed"] is None)
        exp_fail = sum(1 for r in rs if r["expected_failure"] and r["passed"] is False)
        total_time = sum(r["elapsed_s"] for r in rs)
        return {"method": method, "total": len(rs),
                "pass": passed, "fail": failed, "skip": skipped,
                "expected_fail": exp_fail, "time_s": total_time}

    summaries = [summarize(m[0]) for m in METHODS]
    case_file_bytes = CASE_FILE.stat().st_size

    with OUT_MD.open("w", encoding="utf-8") as f:
        f.write("# Python JWT / Session Footgun Correctness Lab — Results\n\n")
        f.write(f"**Python:** {platform.python_version()} ({platform.python_implementation()})\n\n")
        f.write(f"**Platform:** {platform.platform()}\n\n")
        f.write(f"**Cases:** {len(cases)} ({case_file_bytes} bytes)\n\n")
        f.write(f"**Frozen validation time:** {FROZEN_TIME} (leeway {LEEWAY_S}s)\n\n")
        f.write(f"**Timing:** time.perf_counter()\n\n")
        f.write(f"**Memory:** tracemalloc — current {current_mem/1024:.1f} KiB, peak {peak_mem/1024:.1f} KiB\n\n")
        f.write(f"**Total wall time:** {total_elapsed:.4f}s\n\n")
        f.write(f"**Subprocess count:** 0\n\n")

        f.write("## Summary\n\n")
        f.write("| Method | Kind | Pass | Fail | Skip | Expected-Fail | Time (ms) |\n")
        f.write("|---|---|---:|---:|---:|---:|---:|\n")
        for s in summaries:
            kind = [m[2] for m in METHODS if m[0]==s["method"]][0]
            f.write(f"| {s['method']} | {kind} | {s['pass']} | {s['fail']} | {s['skip']} | {s['expected_fail']} | {s['time_s']*1000:.3f} |\n")
        f.write("\n")

        f.write("## Failures (grouped by method)\n\n")
        for s in summaries:
            if s["fail"] == 0:
                continue
            f.write(f"### {s['method']}\n\n")
            fails = [r for r in rows if r["method"] == s["method"] and r["passed"] is False]
            for r in fails:
                ef = " (expected)" if r["expected_failure"] else ""
                fr = f" — {r['fail_reason']}" if r["fail_reason"] else ""
                f.write(f"- **{r['case_id']}** [{r['category']}] {fr}{ef}\n")
            f.write("\n")

        f.write("## Notes\n\n")
        f.write("- `b64url_decode_only_baseline`: decoding header/payload is NOT authentication.\n")
        f.write("- `strict_hs256_hmac_verifier`: verifies toy HS256 HMAC with `hmac.compare_digest`.\n")
        f.write("- `claims_exp_nbf_iat_validator`: validates exp/nbf/iat with frozen time + leeway.\n")
        f.write("- `claims_aud_iss_validator`: validates aud/iss where present.\n")
        f.write("- `revocation_list_jti_check`: checks toy jti against revoked set.\n")
        f.write("- `opaque_session_lookup_baseline`: opaque session ID lookup — boring but revocable.\n")
        f.write("- `stale_claims_vs_server_state_demo`: token role claims can go stale.\n")
        f.write("- `naive_decode_without_verify`: trusts decoded payload without signature — footgun.\n")
        f.write("- `naive_alg_none_acceptor`: accepts alg none — footgun.\n")
        f.write("- `naive_signature_string_compare`: uses `==` not `hmac.compare_digest` — timing caveat.\n")
        f.write("\n## Conclusion\n\n")
        f.write("Signed tokens can be useful, but browser user sessions have revocation, "
                "replay, expiration, freshness, storage, and statefulness tradeoffs. "
                "Base64url decoding is not validation. "
                "Decoding claims is not signature verification. "
                "“Stateless” often becomes stateful again once you need revocation. "
                "Opaque server-side session IDs are boring but easy to revoke. "
                "Do not use this lab as a JWT implementation.\n")

    print(f"Results: {OUT_JSONL}")
    for s in summaries:
        print(f"  {s['method']}: pass={s['pass']} fail={s['fail']} skip={s['skip']} exp_fail={s['expected_fail']} time={s['time_s']*1000:.2f}ms")

if __name__ == "__main__":
    main()
