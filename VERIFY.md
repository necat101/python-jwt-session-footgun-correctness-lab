# VERIFY.md — Fresh-clone verification

## Commit fb765e2 (HEAD)

Verified 2026-06-27.

```bash
$ git clone https://github.com/necat101/python-jwt-session-footgun-correctness-lab.git jwt-verify
Cloning into 'jwt-verify'...

$ cd jwt-verify
$ python3 -m py_compile generate_cases.py run_lab.py
$ python3 generate_cases.py
Wrote 48 cases to cases/cases.jsonl (27690 bytes), frozen_time=1700000000, python=3.12.3

$ python3 run_lab.py
Results: results/results.jsonl
  b64url_decode_only_baseline: pass=42 fail=0 skip=6 exp_fail=0 time=1.63ms
  strict_hs256_hmac_verifier: pass=42 fail=0 skip=6 exp_fail=0 time=2.27ms
  claims_exp_nbf_iat_validator: pass=38 fail=0 skip=10 exp_fail=0 time=2.14ms
  claims_aud_iss_validator: pass=5 fail=0 skip=43 exp_fail=0 time=2.01ms
  revocation_list_jti_check: pass=4 fail=0 skip=44 exp_fail=0 time=1.92ms
  opaque_session_lookup_baseline: pass=4 fail=0 skip=44 exp_fail=0 time=0.07ms
  stale_claims_vs_server_state_demo: pass=2 fail=0 skip=46 exp_fail=0 time=1.95ms
  naive_decode_without_verify: pass=32 fail=10 skip=6 exp_fail=10 time=0.93ms
  naive_alg_none_acceptor: pass=39 fail=3 skip=6 exp_fail=3 time=3.29ms
  naive_signature_string_compare: pass=42 fail=0 skip=6 exp_fail=0 time=1.43ms
```

All 48 cases generated deterministically.
- All strict methods: 0 failures
- Naive methods: 13 failures, all expected (decode without verify: 10, alg none accept: 3)
- Frozen validation time: 1700000000, leeway: 30s
- Python: CPython 3.12.3 on Linux-6.17.0-1009-aws-x86_64-with-glibc2.39

---

Prior verification: Commit a55d1ce was also fresh-clone verified with identical pass/fail/skip counts.
