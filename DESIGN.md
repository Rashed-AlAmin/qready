# qready: design

Status: written 2026-12-13. v0.1 built 2026-12-14 (see "Build notes" at the end).
Name: **qready**. Licence: MIT. Angle: effort triage + measured precision. v1 = source code only, no endpoints.

Legend: **[V]** = verified on 2026-12-13 at the URL given. **[I]** = inferred, not checked. **[M]** = measured by us (command run, result recorded).

---

## 1. The one-line niche

**Do not count call sites. Estimate how hard the migration is, and publish how often the tool is right.**

Every existing tool answers "where is RSA/ECC?". None we found answers "how much work is it to move off it,
and who has to do that work (you, a dependency, or a config change)?". And no public scan report we found gives a
measured precision figure for its own counts. We ship both: an effort triage per finding, plus a hand-labelled sample
that gives the tool's precision.

Why this angle and not the obvious alternatives:
- "Multi-language + endpoints in one CLI" is already done: Quantum Scan scans code, IaC, certs, containers and TLS/SSH
  endpoints and emits a CBOM and SARIF [V: https://www.openwall.com/lists/oss-security/2026/11/30/20]. A 3-day copy would be weaker.
- "CI GitHub Action" is already done by CBOMkit-action [V: https://github.com/PQCA/cbomkit] and Quantum Scan (same post above).
  We can add a thin Action as a stretch goal, but it is not a niche.
- "Migration effort" is open. Quantum Scan gives a "migration plan ordered by deadline" (same post above). That orders
  findings by date. It does not rate effort. The 2 Dec follow-up post does not mention an effort estimate
  [V: https://www.openwall.com/lists/oss-security/2026/12/02/6].
- Precision is the weak spot of the field: Quantum Scan's own author found only 8 of 118 hand-checked MD5/SHA-1 uses were
  real security choices [V: openwall 2026/12/02/6]. The Quantum-Safe Code Auditor paper reports 71.98% precision
  [V: https://arxiv.org/html/2604.00560v1]. A tool that reports its own precision is the honest version.

---

## 2. Prior art (what each tool does and does not do)

| Tool / work | Does | Does not | Source |
|---|---|---|---|
| **CBOMkit / sonar-cryptography** (IBM, now PQCA) | SonarQube plugin. Finds crypto API calls in Java (JCA, BouncyCastle, JWT libs), Python (pyca/cryptography), Go (stdlib + x/crypto, separate build), C# (.NET). Writes a CycloneDX 1.6 CBOM with file/line evidence. CBOMkit adds a web UI, an API, an OPA "quantum_safe" policy check, a GitHub Action, and theia for containers/dirs. | No C/C++/Rust/JS listed. Needs a running SonarQube (1.8.0 needs SonarQube 26.1+). CBOMkit runs via Docker Compose. Low coverage on some libs (for example x/crypto 16.44%). No endpoint scan. No effort estimate. Only checks algorithm names/OIDs against a quantum-safe list. | [V: https://github.com/PQCA/sonar-cryptography], [V: https://github.com/PQCA/cbomkit] |
| **pqcscan** (Anvil Secure) | Rust CLI. Connects to TLS and SSH servers and records which PQC algorithms they advertise. JSON output plus HTML/CSV/JSON/XML reports. BSD-2. Sibling tool pqcdump reads PCAPs. | No source-code scan. No CBOM mentioned. Only reports PQ support. Does not inventory classical key types in code. | [V: https://github.com/anvilsecure/pqcscan], [V: https://www.helpnetsecurity.com/2025/07/14/pqcscan-open-source-post-quantum-cryptography-scanner/] |
| **Quantum Scan** (Hard Keel), strongest competitor | CLI + GitHub Action. Source code (RSA, ECDSA, ECDH, Ed25519, X25519, DH, JOSE names, MD5, SHA-1, DES/3DES, RC4, ECB, DSA, RSA<2048), Terraform/CFN/K8s/Dockerfile/nginx/Apache/HAProxy config, keys, certs, JWKs, container tarballs, public domains (TLS, SSH, OIDC/SAML, hybrid ML-KEM, CT logs), local/LAN. CycloneDX 1.6 CBOM, SARIF 2.1.0, migration plan ordered by IR 8547 deadline. | Not full data-flow analysis. Terraform variables not followed. No effort rating. Licence changed to PolyForm Shield from 0.8.0 (0.7 and earlier Apache-2.0). Telemetry on by default for workstations. Language list not stated in the post. | [V: openwall 2026/11/30/20], [V: openwall 2026/12/02/6]. Repo github.com/Hard-Keel/quantum-scan-cli returned 404 to our fetch [M] |
| **crypto-detector** (Intuit) | Regex/keyword scan for crypto in source. | Not PQ-aware [I]. github.com/intuit/crypto-detector and the IntuitCryptoDetector org both returned 404 to our fetch [M]. Treat it as gone or moved. | [M] |
| **cbom-action** (GitHub advanced-security) | GitHub Action that builds a CBOM with CodeQL. Per-language matrix. Optional upload to Code Scanning. | Needs a CodeQL database (build per language). No releases listed. No effort or score. | [V: https://github.com/advanced-security/cbom-action] |
| **cdxgen** (OWASP) | General SBOM tool. CBOM covers Java keystores/certs and JS/TS algorithm inventory. Can trace crypto at runtime (CycloneDX 1.7). | CBOM is a side feature. Python/Go/C crypto source coverage not documented in main repo. | [V: https://github.com/cdxgen/cdxgen] (results conflict between forks, so treat coverage as [I]) |
| **OQS Scanner** (Marketplace Action) | Reports a "Quantum Readiness Score" 0-100 and an HNDL (harvest-now-decrypt-later) class. | Only seen via a search snippet. Our fetch of the page 404'd. Method unknown. | [I] |
| **PostQuant** (blog + MIT CLI) | Pattern scan (54 patterns) of Python/JS/TS/Go/Java plus TLS. Letter grades for 15 projects (Go stdlib F with 161 findings, Django D+). | No commit SHAs, no tool version, no precision measure, grade formula not given. | [V: https://dev.to/postquant/i-scanned-popular-open-source-projects-for-quantum-vulnerable-crypto-heres-what-i-found-4p87] |
| **PQC posture / qsafe, pqswitch, qguard, pqaudit, OpenShift tls-scanner -pqc-check** | Many small scanners with the same name pattern. | Not reviewed one by one. Marketing figures (e.g. "86% need migration") not checked. | [I], names from search results only |

### "Scan N repos" studies that already exist (our showcase is NOT first)
- **ESEM 2026, Mehl, "PQC-Readiness of Open-Source Software"**: about 14,500 GitHub repos (stratified sample), Python/Java/Go,
  tree-sitter parsing, classifies calls as vulnerable / quantum-safe / PQC-ready. Finds vulnerable primitives widespread and PQC-ready use
  "exceedingly rare". Code and data on Zenodo (doi:10.5281/zenodo.19634475).
  [V: https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ESEM.2026.53]
- **Hard Keel, 100 most-starred GitHub projects (scanned 20 Nov 2026)**: 36 use RSA/ECC in their own code, 7 name a PQ algorithm,
  8 of 118 MD5/SHA-1 uses were real security choices. [V: openwall 2026/11/30/20 and 2026/12/02/6]
- **PostQuant blog**: 15 projects, letter grades (see table).
- **Shaw, Quantum-Safe Code Auditor (arXiv 2604.00560)**: regex + LLM, 5 libraries, precision 71.98%, recall 100%.
  [V: https://arxiv.org/html/2604.00560v1]

Effect on us: a headline like "X of 50 repos use RSA" is old news three weeks after Hard Keel's post and next to a 14.5k-repo paper.
Our write-up has to lead with something they do not have: **effort tiers + who owns the fix + measured precision**, and a repo set
chosen for **security-critical infrastructure** (not "most starred").

### CBOM spec status
- CBOM was added in CycloneDX 1.6 (April 2024). [V: https://owasp.org/blog/2024/04/09/CycloneDX-v1.6-Released.html]
- CycloneDX 1.6 = ECMA-424 1st edition (June 2024). [V: https://ecma-international.org/publications-and-standards/standards/ecma-424/]
- CycloneDX 1.7 (Oct 2025) expands crypto (algorithm families, curves, crypto registry). Ecma lists a 2nd edition dated Dec 2025.
  [V: https://cyclonedx.org/news/cyclonedx-v1.7-released], date of 2nd edition from search snippet of the Ecma page [I].
- Decision: **emit CycloneDX 1.6** (what CBOMkit, sonar-cryptography and Quantum Scan all emit, so our output can be compared and loaded
  into the CBOMkit viewer). 1.7 is backward compatible, so upgrading later is cheap [I].

### NIST IR 8547 timeline: VERIFIED from the primary PDF
- Final IR 8547 published October 2026 (history entry 10/27/26). [V: https://csrc.nist.gov/pubs/ir/8547/final]
- PDF: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (we extracted the text with pdftotext) [M]:
  - Table 2 (digital signatures): ECDSA (>=112-bit), EdDSA (>=128-bit), RSA (>=112-bit): **"Deprecated after 2030", "Disallowed after 2035"**.
  - Table 4 (key establishment): finite-field DH/MQV, elliptic-curve DH/MQV, RSA (SP 800-56B), all >=112-bit:
    **"Deprecated after 2030", "Disallowed after 2035"**.
  - Symmetric: IR 8547 does not set the TDEA (3DES) dates. Those come from NIST SP 800-131A Rev. 2 (March 2019), Table 1:
    three-key TDEA encryption "Disallowed after 2023", decryption legacy use only; two-key TDEA encryption already disallowed
    [M: pdftotext of https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf, 2026-12-14]. An earlier draft of this
    doc said 3DES was "disallowed in 2030" under IR 8547; that was wrong.
  - Footnote 4: SHA-1 "is currently deprecated for all remaining technical applications and will be disallowed for use in FIPS-validated
    cryptographic modules after 2030."
  - Federal deadline (OMB M-26-15): PQC key establishment by 31 Dec 2030, PQC signatures by 31 Dec 2031, TLS 1.3 support by 2 Jan 2030.
- Final changed from the Nov 2024 draft: the draft let 128-bit-strength RSA/ECC run to 2035 without deprecation; the final deprecates all key sizes
  after 2030. [V: https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/] (secondary source; our PDF read
  agrees that the tables have no key-size exception).
- DSA is not in Tables 2/4 [M]. That fits DSA already being removed from signature generation in FIPS 186-5 [I]. We flag DSA as "already disallowed for new signatures".

---

## 3. Scope for v1

In scope:
1. `qready scan <path>`: scan a local checkout. Languages: Python, Go, Java/Kotlin, JS/TS, C/C++ (OpenSSL/libsodium calls), Rust, C#.
   Also non-code: PEM/DER certs and keys, SSH public keys, JWK files, JWT `alg` strings and TLS cipher/curve lists in config (YAML/TOML/JSON/nginx/HAProxy).
2. Per finding: algorithm, primitive (signature / key exchange / encryption / hash / cipher), quantum status (broken by Shor / weakened / legacy-weak / PQ-safe / PQ-ready),
   NIST IR 8547 date, and the **triage fields** in section 5.
3. Repo-level: readiness score 0-100 with a published formula, plus effort tier S/M/L/XL.
4. Outputs: CBOM (CycloneDX 1.6 JSON), SARIF 2.1.0, Markdown report, CSV row (for the 50-repo study).
5. `qready study repos.txt`: batch runner for the 50 repos (shallow clone at a pinned SHA, scan, delete, next).
6. `qready sample`: draws a stratified random sample of findings with code context into a CSV for hand labelling (the precision measurement).

Out of scope for v1 (stated in the README so nobody thinks we missed it):
- Live TLS/SSH endpoint scanning. pqcscan and Quantum Scan already do it well. Stretch item only (section 8, day 3).
- Data-flow / taint analysis, building the code, container images, binaries.
- Any automatic fix.

---

## 4. Language choice: Python

Python, 3.11+. Reasons: easy to read and review; stdlib `ast` gives exact parsing for Python files; `cryptography` parses certs/keys;
light on a 7 GB laptop (no JVM, no SonarQube, no Docker); the 50-repo batch is I/O bound, so speed is not the limit [I].
Dependencies (all small, pure-Python or wheels): `cryptography`, `pyyaml`, `jsonschema` (to validate the CBOM and SARIF against the official schemas), `pytest`.
No tree-sitter in v1. Reason: wheels for every grammar add setup risk on day 1. Revisit if precision on Go/Java is poor.

---

## 5. Detection and triage approach

### 5.1 Detection (what is there)
- **Rules are data, not code**: `rules/*.yaml`, one rule = id, languages, regex (or Python-AST matcher), algorithm, primitive, quantum status,
  CBOM `cryptoProperties` fields. Adding a library = adding YAML.
- **Code**: language-aware regex on API names, run on text with comments stripped (strings kept, because algorithm names live in strings like `"RS256"`).
  Examples: Python `rsa.generate_private_key`, `ec.generate_private_key`, `hashlib.md5`; Go `rsa.GenerateKey`, `ecdsa.`, `elliptic.P256`, `x509.SHA1WithRSA`;
  Java `KeyPairGenerator.getInstance("RSA")`, `Signature.getInstance("SHA1withRSA")`; C `RSA_new`, `EVP_PKEY_RSA`, `EC_KEY_new_by_curve_name`, `DES_ede3`;
  JS `crypto.generateKeyPairSync('rsa'`, `createHash('md5')`; Rust `rsa::`, `p256::`, `ring::signature::ECDSA_`.
- **Python files**: stdlib `ast` instead of regex, so `hashlib.md5(usedforsecurity=False)` is caught exactly.
- **Files**: parse PEM/DER with `cryptography` to get real key type and size (RSA-1024 vs RSA-4096 is a fact, not a guess).
- **PQ presence**: rules for ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+, X25519MLKEM768, sntrup761, so a repo gets credit for hybrid/PQ work.
- **Dependencies**: read go.mod, requirements/pyproject, package.json, pom.xml, Cargo.toml, *.csproj for crypto libraries → CBOM library components.

### 5.2 Triage (the niche): four fields per finding, each with the reason written out
1. **Owner**: `first-party` / `test` / `docs-example` / `vendored` (vendor/, third_party/, node_modules/) / `generated`. Path rules plus header markers ("Code generated ... DO NOT EDIT").
   Only first-party counts toward effort; the rest is listed but not scored.
2. **Role** (mainly for hashes): `security` (sign, verify, hmac, password, token, cert, key) vs `non-security` (checksum, etag, cache, fingerprint, git object ID, dedup, `usedforsecurity=False`).
   Keyword window of +/- 3 lines plus variable names. Hard Keel's 8/118 result says this field matters most for MD5/SHA-1.
3. **Agility**: `delegated` (the code asks a library/TLS stack for defaults, e.g. `ssl.create_default_context()`, Go `tls.Config{}` with no curve list → fix = upgrade a dependency),
   `configurable` (algorithm read from config/constant table), `hard-coded` (literal algorithm at the call site).
4. **Persistence / interop**: does the finding touch data at rest or other parties? Signals: key serialization (PEM/PKCS#8/JWK/known_hosts), JWT `alg` / `kid`,
   certificate issuance, SSH host keys, wire protocol identifiers, DB/migration files. Persisted or on-the-wire = hard (old data and old peers must keep working).

### 5.3 Effort model (heuristic, published in full)
- Group first-party findings into **decision sites**: unique (file, enclosing function, algorithm). Ten calls in one helper = one decision.
- Points per decision site: base 1; hard-coded +1; configurable +0; delegated = 0.5 total; persisted/interop +3; signature on long-lived artefacts (certs, releases, tokens) +1.
- Repo effort tier by total points: S < 5, M 5-19, L 20-59, XL >= 60. Thresholds are a first guess; they will be tuned on the 5 pilot repos **before** the 50-repo run,
  then frozen and recorded with a git tag. No retuning after seeing the 50 results.
- Honesty rule: the write-up calls this an "effort triage", never "hours". It is validated only by agreement with a human's blind effort rating on 10 repos (section 7).

### 5.4 Readiness score (0-100, formula in the README)
`score = 100 - exposure_penalty - legacy_penalty + pq_credit`, clamped 0-100, where exposure = first-party Shor-broken effort points (log-scaled),
legacy = security-role MD5/SHA-1/3DES/RC4/RSA<2048 sites, pq_credit = up to +15 for PQ/hybrid algorithms found in first-party code or config.
The Markdown report shows each part, so the number can be argued with.

---

## 6. Output formats
- **CBOM**: CycloneDX 1.6 JSON, `cryptographic-asset` components with `cryptoProperties.assetType=algorithm` (plus `certificate` / `related-crypto-material` for keys/certs),
  `evidence.occurrences` with file/line. Our triage fields go in `properties` under a `qready:` namespace so standard tools ignore them safely. Validated against the official 1.6 schema in tests.
- **SARIF 2.1.0**: one result per finding, rule ids from YAML, severity from quantum status + role. Lets GitHub Code Scanning show it.
- **Markdown report**: score, tier, top 10 decision sites with reasons, deadline table from IR 8547.
- **CSV**: one row per repo for the study (repo, SHA, scan date, tool version, counts by status/owner/role, effort points, tier, score).

---

## 7. The ~50 target repos

### Selection rules
1. Crypto sits on the trust path of the product (auth, secrets, signing, PKI/TLS termination, VPN/SSH, end-to-end messaging). Not "most starred". This keeps us apart from Hard Keel's set.
2. Active: pushed in the last 6 months, not archived (checked with the GitHub API on 2026-12-13) [M].
3. Well known: >= ~1,000 stars [M], or a reference implementation of a security spec (TUF, in-toto, Rekor, Notation).
4. **No blockchain or cryptocurrency projects of any kind** (clients, wallets, libraries). Out of scope for this study (geth, Bitcoin Core, Lighthouse, Prysm, Reth).
5. **No pure crypto-primitive libraries** (golang/crypto, rustls, OpenSSL, BoringSSL, JWT libraries). They implement RSA/ECC by design, so every hit is "by design" noise. JWT libraries are used as known-positive test fixtures instead.
6. Excluded after the API check [M]: minio/minio (archived), FiloSottile/mkcert (last push 2024-08-13), ssh-mitm (offensive tool, off-theme).

### The list (50 repos, all checked via the GitHub API on 2026-12-13 [M])
**Identity and auth (10)**: keycloak/keycloak, authelia/authelia, dexidp/dex, oauth2-proxy/oauth2-proxy, ory/hydra, ory/kratos, zitadel/zitadel, goauthentik/authentik, logto-io/logto, supertokens/supertokens-core
**Secrets and keys (6)**: hashicorp/vault, openbao/openbao, getsops/sops, FiloSottile/age, bitwarden/server, Infisical/infisical
**Supply-chain signing (5)**: sigstore/cosign, sigstore/rekor, theupdateframework/python-tuf, notaryproject/notation, in-toto/in-toto
**PKI and TLS termination (9)**: smallstep/certificates, cert-manager/cert-manager, certbot/certbot, cloudflare/cfssl, caddyserver/caddy, traefik/traefik, nginx/nginx, haproxy/haproxy, envoyproxy/envoy
**VPN, SSH, remote access (10)**: WireGuard/wireguard-go, tailscale/tailscale, juanfont/headscale, slackhq/nebula, netbirdio/netbird, OpenVPN/openvpn, openssh/openssh-portable, paramiko/paramiko, gravitational/teleport, pomerium/pomerium
**Messaging (5)**: element-hq/synapse, signalapp/Signal-Server, signalapp/libsignal, matrix-org/matrix-rust-sdk, mattermost/mattermost
**DNS (2)**: coredns/coredns, NLnetLabs/unbound
**Everyday platforms and HTTP clients (3)**: psf/requests, urllib3/urllib3, grafana/grafana
**Spares**: none fixed yet. hashicorp/boundary was a candidate but the API shows it archived [M]. Pick 2 spares by the same rules (kubernetes/kubernetes is too big to use).

Notes:
- openssh-portable, libsignal, tailscale and age are likely PQ-positive controls inside the real set (OpenSSH ships hybrid PQ key exchange, Signal has PQXDH) [I: confirm from the scan output, do not claim before].
- Big histories (Infisical ~2.1 GB, grafana ~2.2 GB, teleport ~1.5 GB, mattermost ~1.4 GB per API `size`) [M]: clone with `--depth 1 --filter=blob:limit=1m`, one repo at a time, delete after scan.
- Every scan records the commit SHA. The write-up cites SHAs, not branch names.

---

## 8. Build plan

**Day 1: detection core**
- Package skeleton, CLI (`qready scan`), file walker with size cap (skip >1 MB, binaries, .git), owner classification.
- YAML rule engine + Python AST matcher + PEM/DER/SSH/JWK parsing.
- Rules for all v1 languages and the PQ-presence rules.
- Fixtures + pytest (section 9). Gate: every rule has >=1 positive and >=1 negative fixture, all green.

**Day 2: triage, score, outputs**
- Role, agility, persistence detectors; decision-site grouping; effort points, tier, score.
- CBOM 1.6, SARIF 2.1.0, Markdown, CSV writers. Schema-validation tests.
- Pilot on 5 repos (pyjwt, age, certbot, dex, nginx). Tune effort thresholds, tag `v0.1-frozen-model`. Record pilot numbers before and after tuning.

**Day 3: study run**
- `qready study`: clone (shallow, pinned), scan, delete, CSV append, resume-on-failure. Run all 50 serially.
- `qready sample`: stratified random sample of 200 first-party findings (by language x status) with 7 lines of context, tool verdict hidden, for hand labelling.
- README with the scope/out-of-scope list, score formula and limits.
- Stretch (only if all above is done): composite GitHub Action wrapper; `qready cert <host:port>` that fetches the leaf certificate with stdlib `ssl` and reports key type/size and signature algorithm (no key-exchange group, see risks).

**After the study**: label the 200-finding sample; blind-rate effort S/M/L/XL for 10 repos before looking at the tool's tier; write up the findings.

---

## 9. Test plan

Known-positive fixtures (`tests/fixtures/pos/`), one small file per rule, e.g.:
- Python: `rsa.generate_private_key(65537, 2048)`, `ec.generate_private_key(ec.SECP256R1())`, `hashlib.md5(password)`; Go `ecdsa.GenerateKey(elliptic.P256(), ...)`; Java `Signature.getInstance("SHA1withRSA")`;
  C `EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL)`; JS `crypto.generateKeyPairSync('ec', ...)`; config `alg: RS256`, `ssl_ciphers ... DES-CBC3-SHA`.
- A real RSA-1024 PEM and an RSA-4096 PEM made at test time with `cryptography` (never commit private keys; generate in a fixture).
- PQ-positive: `X25519MLKEM768` in a TLS config, `mlkem768x25519-sha256` in an sshd_config.

Known-negative fixtures (`tests/fixtures/neg/`), the false positives we expect in real repos:
- `hashlib.md5(data, usedforsecurity=False)`; MD5 used for an ETag or cache key; git SHA-1 object IDs.
- Words that contain the letters: "parsable", "persist", "ecdsa" only inside a comment or CHANGELOG, "rsa" inside "universal".
- A test-vector directory and a `vendor/` directory (must be found but marked owner=test/vendored and score 0).
- AES-256-GCM and SHA-256 (must not be flagged as quantum-broken).

Real-repo checks:
- Known positive: jpadilla/pyjwt, mpdavis/python-jose must show RSA and EC findings [I: expected from their docs].
- Known negative: a crypto-free repo (pick one on day 1, e.g. a pure-Python formatter, and confirm by grep before using it).

Guarding the tests themselves:
- Mutation check: delete one rule and confirm its fixture test fails; flip one owner rule and confirm the vendored fixture test fails.
- CBOM/SARIF output validated against the official JSON schemas, plus one CBOM loaded into the CBOMkit viewer later (not in this step: needs Docker).

Precision (the headline number):
- 200 sampled findings, labelled by hand as true / false positive for (a) algorithm and (b) role. Report precision per language and per status with a 95% Wilson interval.
- Recall is only measured on fixtures. The write-up says so plainly.

---

## 10. Risks

| Risk | Mitigation |
|---|---|
| Crowded field: Hard Keel's 100-repo study (Nov 2026) and the 14.5k-repo ESEM paper already exist. | Lead with effort triage, fix ownership and measured precision; cite both studies; different repo set (security infra). |
| Regex false positives, especially MD5/SHA-1. | Role field, AST for Python, comment stripping, negative fixtures, published precision. |
| Effort model is a guess. | Called "triage", formula published, frozen before the 50-repo run, checked against a blind human rating. |
| A scan finds a real weakness (e.g. MD5 password hashing, hard-coded RSA-1024 key). | Do not publish it. Report privately via the project's SECURITY.md first; publish only after a fix or 90 days. |
| Licence: Quantum Scan moved to PolyForm Shield. | Write our own code; do not copy rules or code from it. Our licence: MIT. |
| 7 GB RAM laptop. | One repo at a time, stream files, 1 MB file cap, shallow partial clones, no Docker/JVM. |
| Numbers go stale. | Every number carries scan date, commit SHA, tool version. |
| Python stdlib `ssl` cannot easily show the negotiated key-exchange group [I], so endpoint PQ checks would be weak. | Endpoints out of v1; point readers to pqcscan for that. |

---

## 11. Decisions taken
1. **Angle**: effort triage + measured precision, not "first to scan N repos" (that claim is no longer true).
2. **Endpoints**: out of v1 (pqcscan and Quantum Scan already do it; Python `ssl` is weak there).
3. **Name** `qready`, **licence** MIT.

---

## 12. Build notes (v0.1, 2026-12-14)

Calls made while building, where this design was silent or had to bend. [M] = measured by a command run during the build.

### Scope actually built
- Built: `qready scan`, `qready study`, `qready sample`, `qready precision`, `qready rules`; detectors for all v1 languages,
  config, key material and manifests; triage; effort tier; score; CBOM 1.6, SARIF 2.1.0, Markdown, CSV and a findings JSON.
- Not done (on purpose, per the 2026-12-13 brief): the 50-repo run, the 5-repo pilot (age, certbot, dex, nginx, pyjwt) and the
  `v0.1-frozen-model` tag. **The effort weights and score constants are therefore NOT tuned or frozen yet.** Do the pilot and the tag
  before the study.
- Not done: GitHub Action, `qready cert`, loading a CBOM into the CBOMkit viewer (needs Docker).
- Demo only on pyjwt and markupsafe (section "Demo numbers").

### Decisions
1. **Statuses**: only `shor-broken`, `legacy-weak`, `pq-ready` are emitted. No rule flags AES/SHA-2/SHA-3, so `weakened` and `pq-safe`
   from section 3 are not used. The inventory is "what needs action" plus PQ credit.
2. **RSA < 2048** keys keep status `shor-broken` with `weak_key=true`; they count in the legacy penalty.
3. **Role** has a third value, `unclear` (both or neither keyword sets near the line). Only `security` legacy findings count toward effort.
   Asymmetric primitives are always `security`.
4. **What feeds the tier** (section 5.3 did not say): first-party `shor-broken` sites plus first-party `legacy-weak` sites with role `security`.
5. **Score constants** (section 5.4 gave the shape only): exposure = min(60, 15*log2(1+points)), legacy = min(25, 5*sites),
   pq_credit = min(15, 5*sites). First guesses.
6. **Python AST matches references, not only calls**: `isinstance(k, RSAPrivateKey)` and type hints count as RSA use. Rules can opt into
   `call_only` (used for `ssl.SSLContext`, after the pyjwt demo flagged a type hint). Decision-site grouping absorbs repeat counts.
7. **Python strings**: string rules (JWT names, TLS suites, SSH names) run on Python source with comments and docstrings blanked.
8. **Agility**: `delegated` only comes from rules marked so (Python `ssl.create_default_context()`/`SSLContext()`, Go `tls.Config{}` literals).
   `configurable` = algorithm set in a config file. Code findings are `hard-coded`: every code rule matches a literal algorithm name or an
   algorithm-specific API. (v0.1 also used config-ish words on the line; review found `key_size=settings.KEY_SIZE` made RSA "configurable". Removed.)
9. **Dedupe**: one finding per (file, line, algorithm).
10. **Dependencies** are CBOM library components only. I dropped a "PQ-capable library" flag because it would have been unverified claims.
11. **Negative fixtures**: besides hand-written near-misses, every positive fixture is commented out at test time and must give zero findings.
    That gives each rule a negative without keeping two copies in sync.
12. **SHA-1 test certificate** is made with the `openssl` CLI: cryptography 51.0.1 raises `UnsupportedAlgorithm` when asked to sign with SHA-1 [M].
13. **Docs files** (`.md`, `.rst`, `.txt` other than requirements) are not scanned, so CHANGELOG mentions never count.
14. **Function names** outside Python come from a backward regex scan for a function header. Heuristic; `<module>` when nothing matches.
15. **SARIF levels**: first-party `legacy-weak` + `security` = error; first-party `shor-broken` = warning; everything else = note.
16. **Labelling sheet** shows the claimed algorithm (needed to judge it) and hides owner/role/agility/persistence. The answer key goes to
    `work/labelling-keys/` (git-ignored); `qready sample` refuses to write it next to the sheet. The v0.1 key file was removed from git history.

### Mutation ledger [M] (break one thing, run the suite, restore)
| # | Mutation | Suite result |
|---|---|---|
| M1 | Delete rule `go-ecdsa` | 2 failed |
| M2 | Remove `vendor` from vendored dirs | 2 failed |
| M3 | Disable `//` comment stripping | 15 failed |
| M4 | Ignore `usedforsecurity=False` | 1 failed |
| M5 | Stop blanking Python docstrings | 2 failed |
| M6 | Persisted weight +3 -> +2 | 1 failed |
| M7 | Drop `\b` before `rsa.` in `go-rsa` | **0 failed (survived)**; fixed by adding `myrsa.PublicKey{}` near-miss, then 2 failed |
| M8 | Drop `call_only` from the Python TLS rule | 2 failed |

### Review round (2026-12-14): independent reviewer returned FIX-FIRST
| Item | Outcome |
|---|---|
| Prose strings ranked as top findings (`"we moved from ssh-rsa to ed25519"`, `"Choose 'ES256'"`) | Fixed: rules in `common.yaml` carry `value_check`; a match inside a string (or an unquoted config value) is dropped when the value contains a plain lower-case word |
| Go aliased import, Java constant, Node `createSign('RSA-SHA256')`, PEM in a source string | Fixed (all four). Residual limits listed in README "Known limitations" |
| `key_size=settings.X` made RSA "configurable"; `saved_count` set persisted | Fixed (see decision 8; `save(`/`.save_x(` calls only) |
| `tls.Config{}` in a go >= 1.24 module called Shor-broken | Fixed: verified on https://go.dev/doc/go1.24 [V 2026-12-14]; reported `pq-ready` (`TLS-default-hybrid`) unless `tlsmlkem=0` or `CurvePreferences`; no PQ credit. Python `ssl` only annotated (OpenSSL build unknown from source) |
| 3DES "disallowed in 2030" | Fixed: SP 800-131A Rev. 2 Table 1, three-key TDEA encryption disallowed after 2023 [M: read from the PDF] |
| `SHA256withDSA` / `MD5WithRSA` labels, EC+ECDSA double finding, absolute root in findings.json | Fixed |
| Planning/person text in this doc; answer key next to the blind sheet | Fixed; key removed from history (local-only history, rewritten) |

Found while fixing: the embedded-PEM test showed that the +/-3-line `context` copied key base64 into findings.json. PEM bodies are now
redacted before snippets and context are built.

Mutation ledger, round 2 [M]: each mutant below made exactly 1 test fail (87 tests at the time).
M9 no prose filter; M10 no Go alias resolution; M11 no Java constant resolution; M12 no embedded-PEM scan; M13 no PEM redaction;
M14 no go.mod check; M15 no EC dedupe; M16 PQ credit for the Go default.

### Review round 2 (2026-12-14)
- Regression fixed: the first prose filter judged an unquoted config line as a whole, so `bind :443 ssl crt /etc/x.pem ciphers ECDHE-...`
  and `signing: {alg: RS256, kid: main}` were dropped. Config prose now = 2+ English function words within 4 tokens of the match.
  Quoted strings keep the whole-string test (the string is the value).
- One-line PEM with literal `\n` escapes (service-account JSON) and `"...\n" +` concatenation now parse and are redacted.
  A first version also ate a base64 `+` at the start of a line; a flaky test exposed it, and a fixed unit test now covers it.
- Cheap fixes: spaces inside JWT alg quotes, same-file JS string constants, `algorithm: RSA`-style config keys.
- Mutation ledger round 3 [M], suite of 102: M17 config prose never (2 failed), M18 any neighbour word = prose (7), M19 no unescape (3),
  M20 old seam regex (2), M21 no JS constants (1), M22 no stray-space (1), M23 key-file not preferred in dedupe (2).

### Demo numbers [M] (qready 0.1.0, 2026-12-14)
- jpadilla/pyjwt @ `0d231bfe088fc9af9a102ad04533daa50cbb2ac5`: 277 findings (96 first-party, 181 test), 32 decision sites,
  126.0 points, tier XL, score 35 (after the review fixes; before them: 278 findings, 99 first-party, 179 test). pyjwt is a JWT library: RSA/ECC there is by design (rule 5 in section 7 keeps such repos out of the study).
- pallets/markupsafe @ `4e111271b1494995708a9e878a10829b5e10c7ba`: 0 findings, score 100, tier S. A grep for md5/sha1/rsa/ecdsa/hashlib/cryptography
  over its .py/.c/.toml files found nothing either.
- Pilot labels (2026-12-14, one labeller, `labelling/pilot-pyjwt.labelled.csv`) [M: `qready precision`]: algorithm 50/50 (Wilson 95% 92.9%-100%);
  role 17 security, 0 non-security, 33 unclear, so role precision is not measured. Easy sample (one repo, one language,
  JWT library). The precision report first counted "unclear" as disagreement (printed 34%); it now reports unclear rows separately.

### Known gaps
- No PHP, Ruby, Swift. Kotlin shares the Java rules. Go/Java/JS coverage is API-name based and will miss wrapper libraries.
- Role and persistence keywords are English-word heuristics; expect noise until the labelled sample says how much.
- The study runner was tested on a local git repo only, not yet against GitHub.
- Tested on Python 3.14.4 only.
