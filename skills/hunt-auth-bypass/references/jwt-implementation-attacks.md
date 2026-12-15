# JWT implementation attacks — Token Time Bomb / JWTeemo (Yang et al., NDSS 2026)
The paper tested 43 libraries in 10 languages: 31 new bugs, 20 CVEs, five types. Test with
tokens you are entitled to.
- **PBES2 `p2c` (the paper's "Billion Hashes"):** `p2c` sets the key-derivation iteration
  count. Detect *acceptance only*: one JWE with `alg: PBES2-HS256+A128KW` and a small `p2c`
  (≤1000). An error that differs from the one for an unsupported alg means the library
  runs PBES2. Never raise `p2c` or time CPU on a live host — that is the DoS. Report as a
  candidate, with the library version, under the programme's DoS policy.
- **Format confusion:** re-serialise your own valid token as flattened JSON JWS. Accepted =
  the library takes the JSON form; a finding only if the app reads claims elsewhere (the
  paper's Kubernetes case split the compact form on dots to read `iss`).
- **Signature/encryption confusion:** a 5-part JWE where a JWS is expected; the paper's
  libraries (jose-jwt CVE-2024-24238, json-jwt CVE-2023-51774) chose JWE by counting dots.
  Proof: claims from a token you built without the signing key are honoured.
- **Unknown `alg`:** the paper does not count this as a vulnerability — unsupported-alg
  errors were a main source of its false positives. A 500 on `alg: FOO` is not a finding.
- Compression (`zip: DEF`) DoS is the fifth type: not tested here.

Source: https://www.ndss-symposium.org/ndss-paper/token-time-bomb-evaluating-jwt-implementations-for-vulnerability-discovery/
