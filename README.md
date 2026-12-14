# qready

`qready` scans source code for cryptography that a large quantum computer could break, and tells you
**how much work it is to move off it**, not just where it is.

Status: v0.1, source code only. Precision has been measured only on a small one-repo pilot (see "How accurate is it?").

## What it finds

| Kind | Examples | Status it gets |
|---|---|---|
| Public-key crypto broken by Shor's algorithm | RSA, ECDSA, ECDH, Ed25519, X25519, finite-field DH, JWT `RS256`/`ES256`, TLS `ECDHE-*` suites, SSH `ssh-rsa` | `shor-broken` |
| Crypto that is weak already today | MD5, SHA-1, 3DES, DES, RC4, Blowfish, DSA, SHA-1 certificate signatures, RSA keys under 2048 bits | `legacy-weak` |
| Post-quantum or hybrid crypto (credit, not a problem) | ML-KEM, ML-DSA, SLH-DSA, `X25519MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519` | `pq-ready` |

Where it looks:

- **Code** in Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++ (OpenSSL, libsodium), Rust and C#.
  Python is parsed with the standard `ast` module, so `from hashlib import md5 as h; h(x)` is still caught and
  `hashlib.md5(x, usedforsecurity=False)` is marked non-security. Other languages use regular expressions on
  the code with comments removed (strings are kept, because names like `"RS256"` live in strings).
- **Config**: YAML, TOML, JSON, nginx/HAProxy-style `.conf`, `sshd_config` (JWT `alg`, TLS cipher suites and groups, SSH algorithms).
- **Key material**: PEM/DER certificates and keys, OpenSSH keys, `known_hosts`/`authorized_keys`, JWK/JWKS files.
  Keys are parsed with the `cryptography` library, so "RSA-1024" is a fact, not a guess. Key material is never copied into the output.
- **Dependency manifests** (`go.mod`, `requirements.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `Cargo.toml`, `*.csproj`):
  crypto libraries are listed in the CBOM. They do not change the score.

The detection rules are plain YAML in [`qready/rules/`](qready/rules). Adding a library means adding a rule there.
`qready rules` lists them all.

## Why it matters

NIST's transition plan, **NIST IR 8547** (final, October 2026), sets these dates:

| Algorithm family | Deprecated | Disallowed | Where in IR 8547 |
|---|---|---|---|
| RSA, ECDSA, EdDSA digital signatures | after 2030 | after 2035 | Table 2 |
| Finite-field DH/MQV, elliptic-curve DH/MQV, RSA key establishment | after 2030 | after 2035 | Table 4 |
| SHA-1 | deprecated now | disallowed in FIPS-validated modules after 2030 | footnote 4 |

Source: NIST IR 8547, https://csrc.nist.gov/pubs/ir/8547/final
(PDF: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf).

3DES (TDEA) is not covered by IR 8547. Its dates come from NIST SP 800-131A Rev. 2 (March 2019), Table 1:
three-key TDEA encryption was deprecated through 2023 and is **disallowed after 31 December 2023**; decryption is
allowed for legacy use only; two-key TDEA encryption is already disallowed
(https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf). The final version deprecates **all** RSA/ECC key
sizes after 2030; there is no exception for larger keys.

Data encrypted today with RSA or ECDH key exchange can be recorded now and decrypted later, once a large quantum
computer exists ("harvest now, decrypt later"). So the work has to start well before the deadline.

## The part other scanners skip: effort triage

Counting call sites says little. Ten calls inside one helper function are one decision to change.
A hard-coded RSA key that signs stored tokens is far more work than a TLS client that just uses the library default.
So every finding gets four extra fields, each with the reason written out:

1. **Owner**: `first-party`, `test`, `docs-example`, `vendored` (`vendor/`, `third_party/`, `node_modules/`...) or `generated`
   (`*.pb.go`, "Code generated ... DO NOT EDIT"). Only first-party findings count toward effort and score.
2. **Role** (for hashes and ciphers): `security` (password, signature, token, HMAC...), `non-security`
   (checksum, ETag, cache key, git object ID, `usedforsecurity=False`) or `unclear`. Public-key algorithms are always `security`.
3. **Agility**: `delegated` (the code takes the TLS library's default; fix = upgrade the library),
   `configurable` (algorithm read from config) or `hard-coded`.
4. **Persisted / interop**: does the algorithm touch stored keys, certificates, tokens or a wire protocol?
   Then old data and old peers must keep working during the switch, which is the expensive part.

First-party findings are grouped into **decision sites**: one per (file, function, algorithm). Points per site:

| Rule | Points |
|---|---|
| Base | 1 |
| Hard-coded | +1 |
| Configurable | +0 |
| Delegated to a library default | 0.5 in total |
| Persisted or on the wire | +3 |
| Signature on a long-lived artefact (certificate, release, token) | +1 |

Only sites that need migrating count: first-party `shor-broken`, plus first-party `legacy-weak` with role `security`.
**Effort tier** from the total: **S** < 5, **M** 5-19, **L** 20-59, **XL** >= 60.
This is a triage, not a number of hours. The weights are a first guess and will be tuned once on a small pilot set,
then frozen before any large study.

### Readiness score (0-100, higher is better)

```
score = clamp(100 - exposure - legacy + pq_credit, 0, 100)
exposure  = min(60, 15 * log2(1 + Shor-broken effort points))
legacy    = min(25, 5 * number of security-role legacy sites and weak keys)
pq_credit = min(15, 5 * number of first-party PQ/hybrid sites)
```

The Markdown report prints each part, so you can see where the number came from and argue with it.

## Install

Needs Python 3.11 or newer. From this folder:

```
python3 -m venv .venv
.venv/bin/pip install -e .
```

Dependencies: `cryptography`, `pyyaml`, `jsonschema`. Tests also need `pytest`.

## Run it

Scan a checkout and print a Markdown report:

```
.venv/bin/qready scan path/to/repo
```

Write every format into a folder:

```
.venv/bin/qready scan path/to/repo -o results/
```

This writes:

| File | What it is |
|---|---|
| `report.md` | Score, tier, top 10 decision sites with reasons, NIST deadline table |
| `cbom.json` | CycloneDX 1.6 CBOM (crypto bill of materials). Triage fields sit under `qready:` properties |
| `sarif.json` | SARIF 2.1.0, one result per finding. GitHub Code Scanning can show it |
| `findings.json` | Every finding with all triage fields and reasons |
| `summary.csv` | One row with the counts, tier and score |

Use `-f json|cbom|sarif|csv` instead of `-o` to print one format to the screen.

Other commands:

- `qready study repos.txt -o out/` scans a list of repos one at a time: shallow fetch at a pinned commit
  (`owner/repo <sha>` per line), scan, save, delete the clone. Re-running skips repos already done.
- `qready sample out/*/findings.json -n 200 -o labelling/sheet.csv` draws a stratified random sample for hand labelling.
- `qready precision labelling/sheet.csv` computes precision from the labelled sheet.

## Example output

Real run on [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) at commit `0d231bf`, 14 Dec 2026
(trimmed; pyjwt is a JWT library, so it uses RSA/ECC by design):

```
# qready report: jpadilla/pyjwt

- Readiness score: 35/100 (higher is more quantum-ready)
- Effort tier: XL (126.0 points over 32 decision sites). This is a triage, not an estimate of hours.
- Findings: 277 total. By status: legacy-weak 2, shor-broken 275.
- By owner: first-party 96, test 181. Only first-party findings count toward effort and score.

| Part | Value |
|---|---|
| Start | 100 |
| Exposure penalty (Shor-broken effort points: 121.0) | -60.0 |
| Legacy penalty (1 security-role MD5/SHA-1/3DES/RC4/DSA sites or weak keys) | -5.0 |
| PQ credit (0 first-party PQ/hybrid sites) | +0.0 |
| Score | 35 |

| Points | Algorithm | File | Function | Why |
|---|---|---|---|---|
| 6.0 | RSA-signature | jwt/utils.py:137 | <module> | base 1; hard-coded +1; persisted/interop +3; signature on long-lived artefact +1 |
| 5.0 | RSA | jwt/algorithms.py:546 | prepare_key | base 1; hard-coded +1; persisted/interop +3. nearby code touches stored or exchanged material: 'load_pem' |
```

The same run on [pallets/markupsafe](https://github.com/pallets/markupsafe) (commit `4e11127`, no crypto) gives
0 findings, score 100, tier S.

## How accurate is it?

**Only a small pilot so far.** A scanner that reports counts without its own error rate is hard to trust, so qready
comes with the tooling to measure it, and a first pilot has been labelled.

### Pilot result (14 Dec 2026)

50 findings drawn at random (seed 2026) from the 96 first-party findings in
[jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) at commit `0d231bf`, labelled by one person.
Labels: [`labelling/pilot-pyjwt.labelled.csv`](labelling/pilot-pyjwt.labelled.csv).

| Measure | Result |
|---|---|
| Algorithm right (is the claimed algorithm really used on that line?) | 50 / 50 = 100% (95% Wilson interval 92.9% - 100%) |
| Role labels | 17 security, 0 non-security, 33 unclear |
| Tool says "security", labeller decided | 17 / 17 agree (95% Wilson interval 81.6% - 100%); the 33 unclear rows are left out |

How to read this:

- **It is an easy sample.** One repo, one language (Python), and pyjwt is a JWT library: the flagged lines name
  the algorithm outright (`RSAPrivateKey`, `"ES256"`, `ssh-rsa`). It says little about precision on mixed real-world code.
- **One labeller.** No second opinion, so labeller error is not measured.
- **Role precision is not measured yet.** Two thirds of the role labels are "unclear", and none is "non-security".
  The tool marks every asymmetric finding "security" by design, so this sample cannot show role errors.
- The interval is the honest number: with 50 rows, 100% observed means "at least about 93%", not "perfect".
- The headline figure will come from a multi-repo labelled sample (200 findings, several languages) drawn after the
  repo study.

### How the measurement works

1. `qready sample` picks random first-party findings, stratified by language and status, with 7 lines of code each.
   The sheet shows the claimed algorithm but hides the tool's role/owner verdicts, so the labeller is not nudged.
   The verdicts go to a separate answer-key file in `work/labelling-keys/` (git-ignored), never next to the sheet.
2. A person marks each row: is the algorithm right (`Y`/`N`), and is the use security-relevant?
3. `qready precision` reports precision overall, per language, per status and per rule, with 95% Wilson intervals.

Recall is only checked against the test fixtures, not against real code.

## Known limitations

- **Source code only.** Live TLS/SSH endpoints are not scanned. For that, see [pqcscan](https://github.com/anvilsecure/pqcscan).
- Pattern and AST matching, not data-flow analysis. A finding means the code names the algorithm, not that the path runs.
  An algorithm chosen at run time (`Signature.getInstance(config.alg)`, `jwt.encode(..., algorithm=settings.ALG)`) is not found.
- Name resolution is shallow:
  - Go: aliased imports of `crypto/...` and `golang.org/x/crypto/...` are resolved (`crsa "crypto/rsa"`); other wrapper packages are not.
  - Java/Kotlin: `getInstance(ALG)` is resolved only when `ALG` is a string constant in the same file.
  - JavaScript/TypeScript: `generateKeyPairSync(KEY_TYPE)`, `createHash(HASH)` and similar are resolved when the
    constant is a string `const`/`let`/`var` in the same file. Imported constants are not.
  - Node: `createSign('RSA-SHA256')` is found; `createSign('SHA256')` is not, because the algorithm then depends on the key.
- Algorithm names inside strings count only when the string looks like a value (`"RS256"`, `" RS256 "`,
  `"ssh-ed25519,rsa-sha2-512"`). A sentence such as `"we moved from ssh-rsa to ed25519"` is skipped. The test for a
  quoted string is "contains a plain lower-case word", so a value string that also holds ordinary words is missed
  (for example a whole config file embedded in one string).
- In unquoted config files, a match is skipped only when two or more English function words ("we", "from", "to",
  "use", ...) sit within 4 words of it. Directive keywords (`bind`, `ssl`, `crt`, `ciphers`, `alg:`) do not count, so
  `bind :443 ssl crt /etc/x.pem ciphers ECDHE-RSA-...` and `signing: {alg: RS256, kid: main}` are found.
- Config keys that name a key algorithm (`algorithm: RSA`, `keyAlgorithm: ECDSA`, `kty: EC`) are found. Other spellings,
  or the value on a different line from its key, are not.
- PEM keys and certificates pasted into source or config files are found when the `-----BEGIN ...-----` /
  `-----END ...-----` markers are present: multi-line, one line with literal `\n` escapes (e.g. a cloud
  service-account JSON `"private_key"`), or split across `"...\n" +` string concatenation. Their bodies are redacted
  from all output. A block that does not parse is reported only when its header names the type (`BEGIN RSA PRIVATE KEY`).
  Keys stored as bare base64 or hex are not found.
- **Go TLS defaults**: a `tls.Config{...}` literal in a module whose `go.mod` says `go 1.24` or later is reported as
  `pq-ready` (`TLS-default-hybrid`). Go 1.24 enables X25519MLKEM768 by default when `Config.CurvePreferences` is nil
  (https://go.dev/doc/go1.24, crypto/tls). This does not apply when `go.mod` sets `tlsmlkem=0`, when the file sets
  `CurvePreferences`, or when there is no `go` directive. It earns no PQ credit in the score: nobody chose it.
- **Python TLS defaults**: `ssl.create_default_context()` is reported as a classical library default. Whether it negotiates
  a hybrid group depends on the OpenSSL that Python links against, which the source code does not show.
- Python type hints count as use (e.g. `key: RSAPrivateKey`). Decision-site grouping absorbs most of the repeat counts.
- Files over 1 MB, binaries, `.git`, and docs (`.md`, `.rst`, `.txt`) are skipped.
- Owner, role, agility and persistence are keyword and path heuristics. Each one prints its reason so you can check it.
  Agility is about the algorithm choice: a key size read from config does not make a hard-coded RSA call "configurable".
- No automatic fixes.

## Tests

```
.venv/bin/pip install pytest
.venv/bin/pytest
```

Every rule has a known-positive fixture (`tests/fixtures/pos/`) and a known-negative: the same file commented out
must give zero findings, plus hand-written near-misses (`tests/fixtures/neg/`: docstrings, `universal`, `myrsa.PublicKey`,
AES-256-GCM, SHA-256, MD5 for ETags). The CBOM and SARIF output are validated against the official CycloneDX 1.6 and
SARIF 2.1.0 JSON schemas in `tests/schemas/`. Test keys and certificates are generated at test time; none are committed.

## Licence

MIT. See [LICENSE](LICENSE).
