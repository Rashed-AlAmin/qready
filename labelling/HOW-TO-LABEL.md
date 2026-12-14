# How to label findings

Open `pilot-pyjwt.csv` in LibreOffice Calc (or any spreadsheet). The tool's own verdicts live in a separate,
git-ignored file (`work/labelling-keys/pilot-pyjwt.key.csv`). Do not open it until you are done.

For each row, read the `context` cell (the line marked `>` is the finding) and fill three cells:

| Column | What to write |
|---|---|
| `algorithm_correct` | `Y` if the marked line really uses or names the algorithm in `claimed_algorithm` (same family: RSA, EC/ECDSA, EdDSA, ...). `N` if not (a comment, a word that only looks like it, a different algorithm). |
| `role_label` | `security` if this use protects something (signing, verifying, keys, passwords, tokens). `non-security` if not (checksum, cache key, ETag, test of an error path). `unclear` if you cannot tell from the code shown. |
| `notes` | Optional. One line on why, especially for `N`. |

Rules of thumb:

- A type hint such as `key: RSAPublicKey` counts as `Y` for RSA: the code is built around RSA keys.
- A JWT name such as `"RS256"` is `Y` for RSA-signature.
- If you would need to open the file to decide, write `unclear` in `role_label` and still answer `algorithm_correct`.

When done, save as CSV (keep the file name) and ask for the precision run. It reports precision overall, per
language, per status and per rule, each with a 95% Wilson interval.

Status: labelled on 14 Dec 2026, see `pilot-pyjwt.labelled.csv` and the README "How accurate is it?" section.

About this sheet: it is a **pilot**. 50 rows, drawn with seed 2026 from the 96 first-party findings in
jpadilla/pyjwt at commit `0d231bfe088fc9af9a102ad04533daa50cbb2ac5`. pyjwt is a JWT library, so every
RSA/ECC hit is there by design. Use the pilot to check that the sheet works and to calibrate your own calls.
The headline number comes from the 200-row sheet drawn after the repo study.
