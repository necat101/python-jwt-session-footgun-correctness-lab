# Python JWT / Session Footgun Correctness Lab — Results

**Python:** 3.12.3 (CPython)

**Platform:** Linux-6.17.0-1009-aws-x86_64-with-glibc2.39

**Cases:** 48 (27690 bytes)

**Frozen validation time:** 1700000000 (leeway 30s)

**Timing:** time.perf_counter()

**Memory:** tracemalloc — current 373.4 KiB, peak 375.8 KiB

**Total wall time:** 0.0405s

**Subprocess count:** 0

## Summary

| Method | Kind | Pass | Fail | Skip | Expected-Fail | Time (ms) |
|---|---|---:|---:|---:|---:|---:|
| b64url_decode_only_baseline | decode | 42 | 0 | 6 | 0 | 1.578 |
| strict_hs256_hmac_verifier | verify | 42 | 0 | 6 | 0 | 2.275 |
| claims_exp_nbf_iat_validator | claims-time | 38 | 0 | 10 | 0 | 2.147 |
| claims_aud_iss_validator | claims-aud-iss | 5 | 0 | 43 | 0 | 2.122 |
| revocation_list_jti_check | revocation | 4 | 0 | 44 | 0 | 1.964 |
| opaque_session_lookup_baseline | opaque-session | 4 | 0 | 44 | 0 | 0.073 |
| stale_claims_vs_server_state_demo | stale-claims | 2 | 0 | 46 | 0 | 1.958 |
| naive_decode_without_verify | naive-decode | 32 | 10 | 6 | 10 | 0.932 |
| naive_alg_none_acceptor | naive-alg-none | 39 | 3 | 6 | 3 | 3.171 |
| naive_signature_string_compare | naive-sig-compare | 42 | 0 | 6 | 0 | 1.412 |

## Failures (grouped by method)

### naive_decode_without_verify

- **J007** [alg_none]  — naive trust without verify (expected)
- **J008** [unsupported_alg]  — naive trust without verify (expected)
- **J009** [malformed]  — naive trust without verify (expected)
- **J030** [bad_signature]  — naive trust without verify (expected)
- **J031** [bad_signature]  — naive trust without verify (expected)
- **J032** [bad_signature]  — naive trust without verify (expected)
- **J034** [naive_negative]  — naive trust without verify (expected)
- **J035** [naive_negative]  — naive trust without verify (expected)
- **J036** [naive_negative]  — naive trust without verify (expected)
- **J044** [naive_negative]  — naive trust without verify (expected)

### naive_alg_none_acceptor

- **J007** [alg_none]  — naive accepted alg none (expected)
- **J031** [bad_signature]  — naive accepted alg none (expected)
- **J035** [naive_negative]  — naive accepted alg none (expected)

## Notes

- `b64url_decode_only_baseline`: decoding header/payload is NOT authentication.
- `strict_hs256_hmac_verifier`: verifies toy HS256 HMAC with `hmac.compare_digest`.
- `claims_exp_nbf_iat_validator`: validates exp/nbf/iat with frozen time + leeway.
- `claims_aud_iss_validator`: validates aud/iss where present.
- `revocation_list_jti_check`: checks toy jti against revoked set.
- `opaque_session_lookup_baseline`: opaque session ID lookup — boring but revocable.
- `stale_claims_vs_server_state_demo`: token role claims can go stale.
- `naive_decode_without_verify`: trusts decoded payload without signature — footgun.
- `naive_alg_none_acceptor`: accepts alg none — footgun.
- `naive_signature_string_compare`: uses `==` not `hmac.compare_digest` — timing caveat.

## Conclusion

Signed tokens can be useful, but browser user sessions have revocation, replay, expiration, freshness, storage, and statefulness tradeoffs. Base64url decoding is not validation. Decoding claims is not signature verification. “Stateless” often becomes stateful again once you need revocation. Opaque server-side session IDs are boring but easy to revoke. Do not use this lab as a JWT implementation.
