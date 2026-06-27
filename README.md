# Python JWT / Session Footgun Correctness Lab

A tiny, reproducible Python-only lab testing the Hacker News debate around JWTs for browser user sessions.

**HN thread:** https://news.ycombinator.com/item?id=48558147
**Linked article:** https://redis.io/blog/json-web-tokens-jwt-are-dangerous-for-user-sessions/

## What HN was debating

- JWTs and cookies are different concepts and can be combined.
- "JWT for browser sessions" is not the same use case as service-to-service tokens.
- Decoding a JWT is not the same as verifying it.
- Alg none and unsupported alg handling must be explicit in a verifier.
- Token revocation requires state — a denylist, short TTL plus refresh, or some other server-side policy.
- An opaque session ID lookup is boring but easy to revoke.
- Signed claims can become stale when roles or permissions change server-side.
- Replay risk still exists for bearer tokens.
- LocalStorage vs HttpOnly cookie debates are related but not fully tested here.
- This lab does NOT implement production auth, encryption, JWKS, OAuth, OIDC, or public-key JWT validation.
- Third-party libraries are out of scope.
- This lab is intentionally tiny and scoped.

The linked article argues JWTs are dangerous for user sessions — primarily because revocation requires state (defeating the "stateless" argument), claims go stale, and there are footguns like alg none. HN commenters generally agreed JWTs are the wrong tool for browser sessions, while acknowledging they're fine for service-to-service / machine-to-machine use.

## What this lab does

Tests 48 deterministic JWT/session edge cases across 10 stdlib-only methods:

| Method | Description |
|---|---|
| `b64url_decode_only_baseline` | decode header/payload segments only — NOT authentication |
| `strict_hs256_hmac_verifier` | verify toy HS256 HMAC with `hmac.compare_digest` |
| `claims_exp_nbf_iat_validator` | validate exp/nbf/iat with frozen time + leeway |
| `claims_aud_iss_validator` | validate aud/iss claims where present |
| `revocation_list_jti_check` | check toy jti against revoked set |
| `opaque_session_lookup_baseline` | opaque session ID lookup — boring but revocable |
| `stale_claims_vs_server_state_demo` | token role claims vs server-side user state |
| `naive_decode_without_verify` | trusts decoded payload without signature — footgun, expected to fail |
| `naive_alg_none_acceptor` | accepts alg none — footgun, expected to fail |
| `naive_signature_string_compare` | uses `==` not `hmac.compare_digest` — timing caveat |

**Categories covered:** normal, b64url, malformed, bad_signature, alg_none, unsupported_alg, claims_expiry, claims_audience, claims_issuer, revocation, replay_caveat, stale_claims, opaque_session, serialization_caveat, naive_negative, safety_caveat

**Safety:** Toy local lab only. Fake users, fake claims, fake secrets. NOT an auth library. NOT exploit tooling. No real tokens, keys, cookies, domains, or account identifiers.

No pyjwt, python-jose, authlib, cryptography, jwcrypto, requests, node, openssl CLI, jwt CLI, jq, cargo, or anything else. No JWKS fetching. No RSA/ECDSA. Toy HMAC SHA-256 using Python stdlib only.

## Running

```bash
python3 -m py_compile generate_cases.py run_lab.py
python3 generate_cases.py
python3 run_lab.py
```

Output:
- `cases/cases.jsonl` — 48 deterministic cases
- `results/results.jsonl` — per-method results
- `RESULTS.md` — summary table, skip matrix, failure list, conclusions

## Results (CPython 3.12.3)

| Method | Pass | Fail | Skip | Expected-Fail |
|---|---:|---:|---:|---:|
| b64url_decode_only_baseline | 42 | 0 | 6 | 0 |
| strict_hs256_hmac_verifier | 42 | 0 | 6 | 0 |
| claims_exp_nbf_iat_validator | 38 | 0 | 10 | 0 |
| claims_aud_iss_validator | 5 | 0 | 43 | 0 |
| revocation_list_jti_check | 4 | 0 | 44 | 0 |
| opaque_session_lookup_baseline | 4 | 0 | 44 | 0 |
| stale_claims_vs_server_state_demo | 2 | 0 | 46 | 0 |
| naive_decode_without_verify | 32 | 10 | 6 | 10 |
| naive_alg_none_acceptor | 39 | 3 | 6 | 3 |
| naive_signature_string_compare | 42 | 0 | 6 | 0 |

All 13 naive failures are **expected** — decoding without verifying, accepting alg none.

Frozen validation time: 1700000000 (leeway 30s)

See [RESULTS.md](RESULTS.md) for full details.

## Key findings

- Base64url decoding is NOT authentication — anyone can decode JWT segments.
- Strict HMAC verification with `hmac.compare_digest` correctly rejects tampered payloads, tampered headers, wrong secrets, alg none, and unsupported algorithms.
- Claims validation (exp/nbf/iat, aud/iss) catches expired tokens, future nbf/iat, audience mismatch, issuer mismatch.
- Revocation requires state — a jti denylist, short TTL, or server-side policy. "Stateless" becomes stateful again.
- Opaque session IDs are boring but easy to revoke — simple lookup, immediate invalidation.
- Signed claims go stale when server-side roles/permissions change — token says "admin", server says "user".
- Replay risk exists for bearer tokens — a valid signed token can be replayed until it expires.
- Naive decoding without verification trusts tampered claims — footgun.
- Naive alg none acceptance — footgun.
- Naive signature string comparison (`==` instead of `hmac.compare_digest`) — timing attack caveat.

## Scope

This lab is intentionally tiny. It does **not** prove JWT is always bad, and does **not** build a production JWT library. It tests the HN debate in a reproducible way: signed tokens can be useful, but browser user sessions have revocation, replay, expiration, freshness, storage, and statefulness tradeoffs.

No production auth, encryption, JWKS, OAuth, OIDC, or public-key JWT validation. No third-party JWT libraries. Toy HMAC SHA-256 only. Do not use this lab as a JWT implementation.

## Verify

See [VERIFY.md](VERIFY.md) for a fresh-clone verification transcript.
