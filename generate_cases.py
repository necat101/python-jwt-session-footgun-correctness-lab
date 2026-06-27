#!/usr/bin/env python3
"""
generate_cases.py — deterministic JWT/session footgun corpus.

Uses Python stdlib only: base64, json, hmac, hashlib, secrets, time, datetime.
Toy HS256-style HMAC tokens. FAKE secrets, FAKE users. NOT production auth.

Seed: 42
Frozen validation time: 1700000000 (2023-11-14)
"""
import base64
import json
import hmac
import hashlib
import sys
from pathlib import Path

SEED = 42
OUT_DIR = Path("cases")
OUT_FILE = OUT_DIR / "cases.jsonl"

# Toy secrets — FAKE, NOT REAL
TOY_SECRET = b"toy_fake_secret_do_not_use_in_prod_42"
WRONG_SECRET = b"wrong_fake_secret_xxx"

FROZEN_TIME = 1700000000  # 2023-11-14
LEEWAY_S = 30

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def make_toy_jwt(header: dict, payload: dict, secret: bytes = TOY_SECRET) -> str:
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    s = b64url_encode(sig)
    return f"{h}.{p}.{s}"

# Toy revocation / session store
REVOKED_JTIS = {"revoked_jti_123"}
SESSION_STORE = {
    "sess_valid_abc": {"user": "alice", "active": True},
    "sess_revoked_xyz": {"user": "bob", "active": False},
}
SERVER_USER_STATE = {
    "alice": {"role": "admin"},
    "bob": {"role": "user"},
}

RAW_CASES = []

def add(case_id, category, **kwargs):
    RAW_CASES.append({"case_id": case_id, "category": category, **kwargs})

# 1. valid toy HS256
add("J001", "normal",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "iat": FROZEN_TIME - 100, "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True, tampered=False,
    expect_verify=True, expect_claims_ok=True)

# b64url / malformed
add("J002", "b64url",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice"},
    secret="toy", signed=True,
    b64url_mangle="strip_padding",
    expect_verify=True, expect_decode_ok=True)

add("J003", "malformed",
    token_str="aGVhZGVy.cGF5bG9hZA",  # only 2 segments
    expect_decode_error=True, expect_verify=False)

add("J004", "malformed",
    token_str="@@@.@@@.@@@",
    expect_decode_error=True, expect_verify=False)

add("J005", "malformed",
    header_b64="eyJhbGciOiJIUzI1NiJ9",  # valid
    payload_b64="bm90X2pzb24_xx",  # invalid json / b64
    sig_b64="sig",
    expect_decode_error=True)

add("J006", "malformed",
    token_str="a.b.c.d",  # 4 segments
    expect_decode_error=True)

# alg handling
add("J007", "alg_none",
    header={"alg": "none", "typ": "JWT"},
    payload={"sub": "alice"},
    secret=None, signed=False,
    expect_verify=False, expect_alg_none_reject=True)

add("J008", "unsupported_alg",
    header={"alg": "RS256", "typ": "JWT"},
    payload={"sub": "alice"},
    secret="toy", signed=True,
    expect_verify=False, expect_unsupported_alg=True)

add("J009", "malformed",
    header={"typ": "JWT"},  # missing alg
    payload={"sub": "alice"},
    secret="toy", signed=True,
    expect_verify=False, expect_missing_alg=True)

add("J010", "normal",
    header={"alg": "HS256"},  # missing typ — allowed
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True)

add("J011", "malformed",
    header={"alg": "HS256", "typ": "WEIRD"},
    payload={"sub": "alice"},
    secret="toy", signed=True,
    expect_verify=True, expect_wrong_typ=True)

# expiry / time claims
add("J012", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=True)

add("J013", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME - 60},
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=False, expect_expired=True)

add("J014", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "nbf": FROZEN_TIME + 60},
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=False, expect_nbf_future=True)

add("J015", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "iat": FROZEN_TIME + 60},
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=False, expect_iat_future=True)

add("J016", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME - 10},  # expired, but within leeway
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=True, clock_skew_leeway=True,
    note="exp -10s, leeway 30s → ok")

add("J017", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice"},  # missing exp
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=True, expect_missing_exp=True,
    note="missing exp is a caveat, not hard failure here")

# aud / iss
add("J018", "claims_audience",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "aud": "myapp", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_aud_ok=True)

add("J019", "claims_audience",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "aud": "otherapp", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_aud_ok=False)

add("J020", "claims_issuer",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "iss": "https://auth.example", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_iss_ok=True)

add("J021", "claims_issuer",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "iss": "https://evil.example", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_iss_ok=False)

# sub
add("J022", "normal",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True)

add("J023", "malformed",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"exp": FROZEN_TIME + 3600},  # missing sub
    secret="toy", signed=True,
    expect_verify=True, expect_missing_sub=True)

# jti / revocation
add("J024", "revocation",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "jti": "jti_ok_456", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_revoked=False)

add("J025", "revocation",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "bob", "jti": "revoked_jti_123", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_revoked=True)

add("J026", "revocation",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},  # no jti
    secret="toy", signed=True,
    expect_verify=True, expect_revoked=None, expect_missing_jti=True)

# replay / stale
add("J027", "replay_caveat",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "iat": FROZEN_TIME - 100, "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_replay_risk=True,
    note="valid signed bearer token — replayable")

add("J028", "stale_claims",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "role": "admin", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    server_role="user",  # server says alice is now "user", token says "admin"
    expect_verify=True, expect_stale=True)

# opaque sessions
add("S001", "opaque_session",
    session_id="sess_valid_abc",
    expect_session_found=True, expect_session_active=True)

add("S002", "opaque_session",
    session_id="sess_revoked_xyz",
    expect_session_found=True, expect_session_active=False)

add("S003", "opaque_session",
    session_id="sess_unknown_999",
    expect_session_found=False)

# short-lived vs revocation
add("J029", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 60},  # short-lived
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=True,
    note="short TTL trade-off")

# tampering
add("J030", "bad_signature",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "role": "user", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True, tampered_payload={"role": "admin"},
    expect_verify=False, expect_tampered=True)

add("J031", "bad_signature",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True, tampered_header={"alg": "none"},
    expect_verify=False, expect_tampered=True)

add("J032", "bad_signature",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="wrong", signed=True,  # signed with wrong secret
    expect_verify=False, expect_bad_secret=True)

# serialization / naive
add("J033", "serialization_caveat",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "n": 1},
    secret="toy", signed=True,
    expect_verify=True, json_canon_caveat=True)

add("J034", "naive_negative",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True,
    naive_should_trust_decode=True)

add("J035", "naive_negative",
    header={"alg": "none", "typ": "JWT"},
    payload={"sub": "admin"},
    secret=None, signed=False,
    expect_verify=False, expect_alg_none_reject=True,
    naive_should_accept_alg_none=True)

add("J036", "naive_negative",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True,
    naive_sig_compare_caveat=True)

# more edge cases to reach 35-60
add("J037", "b64url",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"x": "foo/bar+baz="},
    secret="toy", signed=True,
    expect_verify=True)

add("J038", "malformed",
    token_str="",
    expect_decode_error=True)

add("J039", "malformed",
    token_str="....",
    expect_decode_error=True)

add("J040", "claims_expiry",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "nbf": FROZEN_TIME - 10, "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_claims_ok=True)

add("J041", "claims_audience",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "aud": ["myapp", "other"], "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_aud_ok=True)

add("J042", "revocation",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "jti": "fresh_jti_789", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    expect_verify=True, expect_revoked=False)

add("S004", "opaque_session",
    session_id="sess_valid_abc",
    expect_session_found=True)

add("J043", "stale_claims",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "bob", "role": "admin", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True,
    server_role="user",
    expect_verify=True, expect_stale=True)

add("J044", "naive_negative",
    header={"alg": "HS256", "typ": "JWT"},
    payload={"sub": "alice", "role": "admin", "exp": FROZEN_TIME + 3600},
    secret="toy", signed=True, tampered_payload={"role": "superadmin"},
    expect_verify=False,
    naive_should_trust_decode=True)

def build_case(raw):
    case_id = raw["case_id"]
    cat = raw["category"]
    
    # Opaque session case
    if cat == "opaque_session":
        return {
            "case_id": case_id,
            "category": cat,
            "session_id": raw.get("session_id"),
            "expected": {k: v for k, v in raw.items() if k.startswith("expect_")},
        }
    
    # JWT case
    token_str = raw.get("token_str")
    header = raw.get("header")
    payload = raw.get("payload")
    secret_name = raw.get("secret", "toy")
    secret = TOY_SECRET if secret_name == "toy" else WRONG_SECRET if secret_name == "wrong" else None
    
    if token_str is None and header is not None:
        # build token
        if raw.get("signed") and secret:
            token_str = make_toy_jwt(header, payload, secret)
        else:
            # alg none
            h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
            p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
            token_str = f"{h}.{p}."
    
    # tamper
    if token_str and raw.get("tampered_payload") or raw.get("tampered_header"):
        parts = token_str.split(".")
        if len(parts) >= 2:
            h_b64, p_b64 = parts[0], parts[1]
            sig = parts[2] if len(parts) > 2 else ""
            if raw.get("tampered_header"):
                h_json = raw["tampered_header"]
                h_b64 = b64url_encode(json.dumps(h_json, separators=(",", ":")).encode())
            if raw.get("tampered_payload"):
                p_json = raw["tampered_payload"]
                # merge with original payload
                import copy
                merged = dict(payload)
                merged.update(p_json)
                p_b64 = b64url_encode(json.dumps(merged, separators=(",", ":")).encode())
            token_str = f"{h_b64}.{p_b64}.{sig}"
    
    # b64url mangle
    if raw.get("b64url_mangle") == "strip_padding":
        # token already has no padding (b64url_encode strips it)
        pass
    
    # try decode for expected observations
    decoded_header = None
    decoded_payload = None
    decode_ok = True
    decode_error = None
    
    if token_str:
        try:
            parts = token_str.split(".")
            if len(parts) < 2:
                raise ValueError("wrong segments")
            h_raw = b64url_decode(parts[0])
            p_raw = b64url_decode(parts[1])
            decoded_header = json.loads(h_raw)
            decoded_payload = json.loads(p_raw)
        except Exception as e:
            decode_ok = False
            decode_error = str(e)
    
    expected = {k: v for k, v in raw.items() if k.startswith("expect_")}
    expected["decode_ok"] = decode_ok
    if decoded_header:
        expected["decoded_header"] = decoded_header
    if decoded_payload:
        expected["decoded_payload"] = decoded_payload
    
    return {
        "case_id": case_id,
        "category": cat,
        "token": token_str,
        "header": header,
        "payload": payload,
        "session_id": raw.get("session_id"),
        "secret_used": secret_name if secret else None,
        "frozen_time": FROZEN_TIME,
        "leeway_s": LEEWAY_S,
        "server_role": raw.get("server_role"),
        "note": raw.get("note"),
        "expected": expected,
        "raw_flags": {k: v for k, v in raw.items() if k.startswith("expect_") or k.startswith("naive_") or k in {"clock_skew_leeway", "json_canon_caveat", "naive_sig_compare_caveat"}},
    }

def main():
    OUT_DIR.mkdir(exist_ok=True)
    with OUT_FILE.open("w", encoding="utf-8") as f:
        for raw in RAW_CASES:
            rec = build_case(raw)
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    size = OUT_FILE.stat().st_size
    print(f"Wrote {len(RAW_CASES)} cases to {OUT_FILE} ({size} bytes), frozen_time={FROZEN_TIME}, python={sys.version.split()[0]}")

if __name__ == "__main__":
    main()
