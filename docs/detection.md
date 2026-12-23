# Detection: rules, scoring and limits

The scanner is a small set of deterministic, explainable rules in [backend/app/scanner/](../backend/app/scanner/). All points, phrase lists, caps, bands and limits live in one file, [rules.py](../backend/app/scanner/rules.py) (`RULES_VERSION = "2"`). The CLI and the API both call the same `analyze()` function, and a test checks they agree.

## Rules

| ID | Category | Points | Fires when | Does **not** fire when |
|---|---|---:|---|---|
| `LINK_IP` | links | 20 | An HTTP(S) link's parsed host is an IPv4/IPv6 literal, including legacy forms such as `0x7f.1` (checked with `ipaddress` and `inet_aton`) | A number appears in the path or query |
| `LINK_MISMATCH` | links | 25 | An anchor's *visible text* shows a web domain whose registrable domain differs from the destination | The text is neutral ("Open document"), or the destination is a subdomain of the shown domain |
| `LINK_UNUSUAL` | links | 5 | The host is on a short, configurable review list (`.zip`, `.mov`, `account-verify.test`) or is punycode (`xn--`) | An unfamiliar but ordinary suffix |
| `SENDER_LOOKALIKE` | sender | 25 | The From domain is exactly **one** edit (RapidFuzz Levenshtein) from a trusted domain, with the same suffix and a main label of at least 5 characters | Exact match, a legitimate subdomain (`mail.example.org`), unrelated names, short labels |
| `REPLY_MISMATCH` | sender | 10 | From and Reply-To have different registrable domains | Reply-To is on the allow-list (for example a helpdesk reply service) |
| `SENDER_SPOOFED` | sender | 35 | The From domain is **trusted**, and its DKIM signature fails verification, or the trusted mail provider reports `dmarc=fail` | The sender is not trusted, the signature is missing, or the key could not be fetched (those are "can't check", not "forged") |
| `URGENCY` | wording | 10 | A phrase such as "act now" or "within 24 hours" (word boundaries, NFKC + casefold) | "Hello", "please", "invoice" alone |
| `CREDENTIALS` | wording | 15 | A request for a password, verification code or login | |
| `PAYMENT` | wording | 10 | Gift cards, wire funds and similar unusual payments | |
| `ATTACH_RISK` | attachments | 20 | The final extension is risky (`.exe`, `.js`, `.scr`, `.vbs`, …) | `.pdf`, `.docx`, `.zip` |
| `ATTACH_DISGUISE` | attachments | 15 | A double extension such as `.pdf.exe`, a right-to-left override in the name, or PE/ELF bytes declared as a harmless type | `MZ` bytes alone only add a *warning* (weak clue). ZIP bytes are never called malicious, because DOCX/XLSX are ZIPs |
| `REPUTATION` | reputation | 30 | An eligible, approved URL or hash has an **existing** VirusTotal report with at least 2 malicious engines | Off by default. Unknown, clean and failed lookups add 0 |

Each rule fires **at most once** per email. Repeats raise `count`, not points.

## Scoring

1. Sum the points per category, then cap each category: links 35, sender 35, wording 25, attachments 35, reputation 30.
2. Sum the categories and clamp to 100.
3. Bands: **0–24 Low risk**, **25–59 Suspicious**, **60–100 Likely phishing**.
4. A score of 0 becomes **Verified safe** only when every condition in the next section holds. Otherwise it stays Low risk, and the result lists what is missing.

The response includes a `breakdown` with raw and capped points per category, plus readable adjustments such as `links capped from 50 to 35`. This lets anyone redo the arithmetic. The score is a **sum of rule matches, not a probability**, so the UI never shows a percentage. A low score alone never means "safe": only positive evidence does (next section).

### Worked example: `samples/high-risk.txt` → 70

```text
From: Support <help@examp1e.org>
Subject: Act now

Please confirm your password at http://192.0.2.10/account
```

| Finding | Why | Points |
|---|---|---:|
| `SENDER_LOOKALIKE` | `examp1e.org` vs. trusted `example.org`: same suffix, label `example` is 7 chars, 1 substitution (`l`→`1`) | 25 |
| `LINK_IP` | host `192.0.2.10` is an IPv4 literal (a documentation range; never visited) | 20 |
| `URGENCY` | "Act now" in the subject | 10 |
| `CREDENTIALS` | "confirm your password" | 15 |
| **Total** | sender 25, links 20, wording 25 (exactly the cap), no clamping | **70 → Likely phishing** |

Reproduce it with `make scan FILE=samples/high-risk.txt` or `backend/.venv/bin/python -m app.cli samples/high-risk.txt --json`.

## Verified safe: positive evidence, not just a low score

> **Deviation from the assignment brief.** The brief says not to promise an email is safe. The owner chose to add one evidence-based "safe" verdict (2026-12-20). It is deliberately narrow, shows its evidence, and says it is not a guarantee.

A score of 0 only means no warning sign was found. "Verified safe" needs proof of three things: **who sent it**, **that we trust them**, and **that nothing in the message leads anywhere else**.

### Proving the sender: SPF, DKIM and DMARC in plain words

The From line is just text: anyone can write `From: alerts@yourbank.com`. Domain owners publish records in DNS so receivers can check:

| Standard | What it proves | Can it be checked later, from a saved file? |
|---|---|---|
| **SPF** | The sending server is on the domain's list of allowed servers | No. Only the receiving server sees the sender's IP address |
| **DKIM** | The domain in `d=` signed the message with its private key, and nothing signed has changed since | **Yes**, by fetching the public key from DNS and checking the signature |
| **DMARC** | The domain that passed SPF or DKIM is the same one shown in From ("alignment") | Yes, from the DKIM result and the From address |

**What the scanner does** ([authentication.py](../backend/app/scanner/authentication.py)):

1. For a `.eml`, it verifies each `DKIM-Signature` itself with `dkimpy` (at most 3). The public key comes from one DNS TXT query for `<selector>._domainkey.<domain>`, within a 2-second budget for the whole scan, with no retries. Editing a single signed character, the body or the From address breaks the signature.
2. It applies DMARC-style **relaxed alignment**: the passing signature's registrable domain must equal the From address's registrable domain. A valid signature from another domain (`unaligned`) proves nothing about the From address. This stops an attacker from signing with their own domain.
3. Optionally, it reads the `Authentication-Results` header written by a mail server named in `TRUSTED_AUTHSERV_IDS` (for example `mx.google.com`). That is the only way to see SPF afterwards. Only the **topmost** header from that server counts, because anyone can add fake ones lower down. It is supporting information: a provider "pass" never makes a message Verified safe by itself, but a provider `dmarc=fail` for a trusted sender adds `SENDER_SPOOFED`.

| Status | Meaning | Effect |
|---|---|---|
| `verified` | An aligned DKIM signature verified | Can be Verified safe |
| `failed` | An aligned signature does not verify: changed or forged | `SENDER_SPOOFED` +35 if the domain is trusted |
| `unaligned` | Valid signature, but from a different domain | Not verified |
| `none` | No signature, or a `.txt` file (no headers to check) | Not verified |
| `unavailable` | Key not found, revoked, DNS timeout or budget used up | Not verified, no points ("can't check" is not "forged") |
| `disabled` | `SENDER_AUTH=off` and no test keys | Not verified |

### The gate: every condition must hold

Checked by `trust_gate()` in [analyze.py](../backend/app/scanner/analyze.py) only when the score is 0. Each passed condition is shown as evidence; each failed one is shown as a reason it is not verified.

1. No rule fired (score 0, which includes no reputation hit).
2. Sender authentication is `verified` (aligned DKIM, checked by this scanner).
3. The From domain is in `TRUSTED_DOMAINS`, or the full address is in `TRUSTED_SENDERS`. Shared providers like `gmail.com` belong in `TRUSTED_SENDERS` as individual addresses, because anyone can sign as `gmail.com`.
4. Every link's registrable domain is the sender's domain or another trusted domain. IP links, lookalikes and `bank.example.evil.test` fail.
5. Attachments are absent, or each is a document type whose actual bytes match its extension (a PDF must start like a PDF; DOCX is a ZIP). Name-only hints, executables and right-to-left tricks fail.
6. Nothing was skipped: no partial coverage and no parser warnings.

### Network, privacy and settings

- `SENDER_AUTH=off|dns`. The default is `off`, so the CLI stays offline. Compose and the AWS nodes set `dns`. `python -m app.cli --no-auth` forces it off.
- DNS reveals only the selector and signing domain to the resolver. No message content leaves the process. The raw `.eml` is kept in memory for the check only and is never stored or logged. The database stores only the status code (`auth_status`) and the verdict.
- On AWS, DNS goes to the VPC resolver, which security groups do not filter, so no new rule was needed.

### Synthetic samples and test keys

`samples/verified*.eml` come from the reserved test domain `northwindbank.example`, which has no real DNS. [make_dkim_samples.py](../scripts/make_dkim_samples.py) signs them with a **throwaway** key, writes only the **public** key to `samples/dkim-test-keys.json`, and discards the private key. The scanner uses that file only when `DKIM_TEST_KEYS_FILE` points at it (local demo via `compose.samples.yaml`; never on AWS). Results then say "synthetic test key".

| Sample | With test keys | Without (real DNS or off) |
|---|---|---|
| `verified.eml` | **Verified safe**, 0 | Low risk, 0: sender `unavailable` or `disabled` |
| `verified-tampered.eml` (one body word changed after signing) | Suspicious, 35: `SENDER_SPOOFED` | Low risk, 0 |
| `verified-unsigned.eml` | Low risk, 0: "no DKIM signature" | Low risk, 0 |
| `verified-unaligned.eml` (signed by `mailer.example`) | Low risk, 0: `unaligned` | Low risk, 0 |

### What Verified safe still cannot tell you

- **A trusted account can be compromised.** If an attacker sends from the real bank's mail system, the signature is genuine. The guidance says so every time.
- **Keys change.** An old email whose key the domain has since rotated shows `unavailable`, not verified and not forged.
- **Forwarding and mailing lists can break signatures** by adding footers or rewriting subjects. A trusted sender's message that went through such a list can show `failed` and `SENDER_SPOOFED`: a false alarm in the safe direction.
- **`.txt` files can never be verified**: there is nothing to check.
- **Trust lists are only as good as their upkeep.** A domain on `TRUSTED_DOMAINS` is trusted for every address under it.

### All fixtures (verified by `backend/tests/test_samples.py`)

| Sample | Score | Verdict | Rules |
|---|---:|---|---|
| `neutral.txt` | 0 | Low risk | none |
| `medium.txt` | 25 | Suspicious | URGENCY, CREDENTIALS |
| `high-risk.txt` | 70 | Likely phishing | SENDER_LOOKALIKE, LINK_IP, URGENCY, CREDENTIALS |
| `html-mismatch.eml` | 60 | Likely phishing | REPLY_MISMATCH, LINK_MISMATCH, URGENCY, CREDENTIALS |
| `invoice-attachment.eml` | 45 | Suspicious | PAYMENT, ATTACH_RISK, ATTACH_DISGUISE |
| `attachment-hint.txt` | 35 | Suspicious | ATTACH_RISK, ATTACH_DISGUISE (name only) |
| `encoded-headers.eml` | 0 | Low risk | none |
| `training-quote.txt` | 25 | Suspicious | **documented false positive** (a training email quoting phishing phrases) |
| `plain-no-headers.txt` | 20 | Low risk | **documented limitation** (a gift-card scam in plain words) |
| `verified*.eml` | 0 | Low risk (offline) | none. With test keys see the table above (`test_authentication.py`, `test_verified_safe.py`) |

## Parsing safety

- `.txt`: a header block is detected only when the first lines look like real headers. Otherwise the first line is kept as body text. An `Attachment: name.pdf.exe` line is treated as a **filename hint** only. No path is ever opened, and name-only analysis cannot prove what the file is.
- `.eml`: parsed by `BytesParser(policy=policy.default)`, which handles folded and RFC 2047 encoded headers. HTML is parsed as data with the stdlib `HTMLParser`: never rendered, no scripts, no images, no redirects, no DNS.
- Limits: 2 MiB, 50 MIME parts, depth 8, 10 attachments, 50 unique URLs. When a limit skips work, the result carries `partial_coverage: true` and a warning. Partial analysis is never presented as proof of safety.
- Evidence is defanged (`example[.]org`) and never includes query strings, user info or filenames.

## Reputation (VirusTotal), off by default

`REPUTATION_MODE=off|fake|virustotal`. Tests use `fake` and `respx` mocks only. The real client:

- reads **existing reports only**: `GET /api/v3/urls/{unpadded urlsafe base64}` and `GET /api/v3/files/{sha256}`. It never submits a URL or file and never sends the email body.
- sends only to the fixed host `www.virustotal.com`, with `follow_redirects=False`, a 3 s total budget, at most 1 URL + 1 hash, and no retries.
- only looks up a URL if it is a bare `https://host/` on an **operator-approved** host list. IPs, user info, queries, fragments and paths are skipped with a reason, never silently rewritten. Hash lookups need a separate opt-in, because a hash also discloses an identifier.
- maps outcomes to `disabled`, `skipped`, `unknown`, `unavailable` or `checked`. A failure adds 0 points plus a coverage warning; it never subtracts.
- stays **off on the AWS nodes**. The public API's quota and terms (no commercial or business-workflow use) cannot be enforced across two shared nodes. A live lookup needs the owner's authorization, an eligible key and approved synthetic indicators, and runs in one CLI session.

## Known limitations (be ready to explain these)

1. **Wording alone stays Low risk.** `plain-no-headers.txt` asks for gift cards urgently but scores 20, because the wording category caps at 25 and there is no sender or link signal. This is a deliberate choice: a few phrases should not label an email "Suspicious" without other evidence. The cost is that some text-only scams score low. That is why Low risk is shown in neutral grey, never as "safe": only Verified safe, which needs a proven and trusted sender, is green.
2. **Quoting is not intent.** A security-training email that quotes "confirm your password" scores 25 (`training-quote.txt`). Phrase rules cannot tell quotation from request.
3. **Most messages cannot prove who sent them.** `.txt` files, unsigned messages and messages whose key cannot be fetched stay unverified, so for them the sender rules are suspicion signals only. See the Verified safe section for what an aligned DKIM signature does and does not prove.
4. **Lookalikes beyond one edit** (homoglyph swaps across scripts, extra words such as `example-security.org`) are not caught by Levenshtein distance 1. Punycode hosts get the small `LINK_UNUSUAL` flag.
5. **Attachment names lie and bytes are only sniffed.** No sandboxing, no archive extraction, no macro analysis.
