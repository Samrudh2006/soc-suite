# The one console: a guided tour

The console at <https://samrudh2006.github.io/soc-suite/console.html> runs the three tools in one tab: drop a log, a packet capture or an email, pick the tab that matches, and the engine for that tab runs in the page. Nothing is uploaded and nothing is kept.

This file is the tour with proof behind it. Every number below was read off the screen after running the file through the console in a real browser, and every step has a screenshot. The four screenshots are in `docs/screenshots/`, numbered in the order you see them here.

Two things to know before you start:

- The first run in a fresh tab downloads about 11 MB of Python runtime and the three engines. On the connection this tour was recorded on it took under ten seconds; the page allows 15 to 30 seconds on a slow one. Every run after that is under a second.
- You need the three sample files. They ship with the tools:
  - `samples/openssh-sample.txt` from <https://github.com/Samrudh2006/loghawk> (30.8 KB)
  - `docs/demo/captures/dns-tunnel-iodine.pcap` from <https://github.com/Samrudh2006/beaconhunter> (75.7 KB)
  - `docs/samples/huntington-bank-phish.eml` from <https://github.com/Samrudh2006/PhishScope> (3.8 KB)

  In the screenshots these appear with a `tour-` prefix (`tour-openssh-sample.txt` and so on). They are byte-identical copies, made so the tour's uploads could be told apart from the originals on the recording machine.

## Step 1: the empty console

![The console before a file is loaded](screenshots/console-01-empty.png)

Three tabs across the top: `LogHawk · logs`, `BeaconHunter · packets`, `PhishScope · email`. Below them one drop zone, one `Choose a file` button, one `Run the engine` button, greyed out, and the status line reading `nothing loaded`.

The drop zone names the file types the selected tab wants, so you do not have to remember them: `.log, .txt, .json, .evtx-derived text` on LogHawk, `.pcap, .pcapng, .cap` on BeaconHunter, `.eml, .txt` on PhishScope.

The footer is the part worth reading before you trust a number on the page: each tab runs the engine that its repository ships, copied here at build time from a pinned commit and checked by hash with `scripts/build_console.py --check`.

## Step 2: LogHawk on 300 lines of sshd

Pick `LogHawk · logs`, choose `openssh-sample.txt`, press `Run the engine`.

![LogHawk result: 300 events, 4 alerts, 2 incidents, 52 rules](screenshots/console-02-loghawk.png)

The status line says `loghawk ran in 0.3s`. The headline says:

```
300 events · 4 alerts · 2 incidents · 52 rules
```

The table under it:

| Incident | Priority | Risk | What it is | ATT&CK |
| --- | --- | --- | --- | --- |
| INC-0001 | P2 | 62.0 | SSH password guessing from a single source | T1110.001 |
| INC-0002 | P2 | 66.0 | SSH password guessing from a single source | T1110.001, T1589.001 |

That is the whole screen. The teaching point is the funnel in the headline, and the console deliberately does not spell it out, so here it is from the same run through the CLI:

- **300 events**, all from sshd: 140 ordinary sshd lines, 131 authentication failures, 24 invalid-user attempts, 5 reverse-DNS failures.
- **4 alerts**, from two rules: `LH-AUTH-001` fired three times at risk 62.0 (8 failed logins each, 07:27:50 to 07:28:00, 07:32:24 to 07:34:04, 08:24:32 to 08:25:06) and `LH-AUTH-002` fired once at risk 48.7 (23 events, username enumeration).
- **2 incidents**: the correlation window merged the first two guessing alerts into INC-0001 (source `112.95.230.3`, user `root`, host `LabSZ`, 16 events) and the third guessing alert with the enumeration alert into INC-0002 (source `5.188.10.180`, user `default`, 31 events).

Two questions this screen should make you ask, and both have answers on it:

1. **Why two incidents with the same title?** Different source addresses. The console shows the title and not the entity, so you have to open the JSON to see `112.95.230.3` and `5.188.10.180` are two different attackers, not one attack counted twice.
2. **Why is the second one 66.0 and the first 62.0?** INC-0002 carries a second ATT&CK technique, `T1589.001` (user enumeration), because the enumeration alert joined it inside the window. INC-0001 is guessing alone.

Say it out loud as the analyst: 300 lines of sshd is a normal afternoon; four rule hits is worth ten minutes; two of them are the same host being guessed at from two addresses, and one of those addresses tried the user list before it tried the passwords. That last part is what moves it from background noise to a P2.

## Step 3: BeaconHunter on a real DNS tunnel capture

Pick `BeaconHunter · packets`, choose `dns-tunnel-iodine.pcap`, press `Run the engine`.

![BeaconHunter result: 438 packets, one finding, dns_tunnels 76.7](screenshots/console-03-beaconhunter.png)

Status: `beaconhunter ran in 0.0s`. Headline:

```
438 packets · 1 flows · 1 finding(s) above the ranking floor
```

| Kind | Score | Client | Server | Port | Why |
| --- | --- | --- | --- | --- | --- |
| dns_tunnels | 76.7 | 10.0.2.30 | | | 222 queries for 222 unique names in 24s |

This capture is the DNS-tunnel example published by Elastic in `elastic/examples` (Apache-2.0), downloaded unmodified by the BeaconHunter repo: sha256 `91fd221e...0609b7b`, 77,524 bytes, 438 packets, 24.5 seconds. It is a real capture, not a fixture written for the page, so the engine should find exactly one thing and it does. The detail behind the one-line reason, from the same capture through the CLI:

- 222 queries, 222 unique names, so a unique-name ratio of 1.0. A content filter or a telemetry agent also asks a lot of DNS questions, but it asks for the same names over and over.
- Mean subdomain length 35.8 characters, longest query name 252, mean entropy 2.98.
- 100% of the queries are TXT, NULL or CNAME records, and 544 queries per minute for 24.5 seconds.
- 438 packets in the file, 434 parsed, one flow.

The teaching point is that uniqueness and record type carry this finding, not volume. The engine's own scoring weights make that checkable: unique ratio 0.22, name length 0.22, entropy 0.20, rate 0.14, record types 0.10, query-name length 0.12.

One caveat you should know before you quote this: `explain` in the CLI prints the wrong arithmetic for this finding. See "Known issues" at the bottom.

## Step 4: PhishScope on a real bank phish

Pick `PhishScope · email`, choose `huntington-bank-phish.eml`, press `Run the engine`.

![PhishScope result: malicious, score 100.0, eight signals](screenshots/console-04-phishscope.png)

Status: `phishscope ran in 0.0s`. Headline:

```
Verdict: malicious · score 100.0 · Quarantine and report to the security team · fitted model
```

| Signal | Category | Points | Why |
| --- | --- | --- | --- |
| risky_url | url | 30.0 | riskiest link 203.198.164.122: host is a bare IP address; credential-harvest wording in path: login, security; link text shows huntington.com but points to 203.198.164.122 |
| credential_request | content | 7.0 | asks the reader to verify/enter account credentials: your account will be, unusual activity, verify your identity |
| high_risk_link | content | 4.0 | 1 high-risk link(s) |
| html_only | content | 2.0 | HTML-only message with no plain-text part |
| suspicious_vocabulary | content | 10.0 | 19 phishing-associated words in 181 words (10.5 per 100) |
| urgency_language | content | 4.0 | urgency pressure: failure to |
| brand_in_body_offdomain | identity | 8.0 | body talks about 'visa' but the sender domain is huntington.com |
| threat_language | content | 3.0 | threat framing: compromised |

The case is in the first row and the analyst should stop there: the link text says `huntington.com` and the href is `203.198.164.122`. Everything after that is supporting weight.

Read the table critically, because the console is showing you less than the engine knows. Three of those eight rows push the score **down**, and the table's `POINTS` column does not say so. The CLI's `explain` for the same message splits them:

```
What raised the score (5 signal(s), strongest first):
  - risky_url (url, 30 point(s), +13.99 to the score)
  - credential_request (content, 7 point(s), +4.93)
  - html_only (content, 2 point(s), +1.51)
  - suspicious_vocabulary (content, 10 point(s), +0.96)
  - urgency_language (content, 4 point(s), +0.95)
What argued the other way (3 signal(s)):
  - high_risk_link (content): 1 high-risk link(s), -4.16 to the score
  - brand_in_body_offdomain (identity): body talks about 'visa' but the sender domain is huntington.com, -0.90
  - threat_language (content): threat framing: compromised, -0.35
The signals above sum to 14.14 raw points on the fitted model, which the engine turns into the 0-100 score above.
```

That changes the story. `high_risk_link` shows 4.0 points in the console table and actually costs 4.16; `brand_in_body_offdomain` shows 8.0 points and costs 0.90. `phishscope explain` says why the brand row is negative, which is the useful part: it fires on the word "visa" appearing inside a Huntington mail, so the engine treats it as noise rather than as impersonation.

The console has the signed numbers in the payload it just downloaded, `score_detail.categories`, and it renders the unsigned `points` instead. See "Known issues".

Say it out loud: a bank mail whose link text and destination disagree is a phish regardless of how many vocabulary signals fired, and the engine's own table puts that one at the top.

## Step 5: what the console does not do

Worth knowing before you demo it, because someone will ask:

- **No per-component breakdown.** The console shows the finding and one reason line. The `explain` output that walks through every weighted component is a CLI feature; the only detail view in the console is `Download the JSON`.
- **Switching tabs clears the result panel.** To compare two runs you have to run them again or keep the downloaded JSON.
- **The headline has a grammar bug:** `1 flows`, `1 finding(s)`. Small, but it is the first line a visitor reads.
- **The BeaconHunter table leaves `SERVER` empty for a `dns_tunnels` row**, because the tunnel finding is keyed on the client and the queried domain, not on a destination address. The JSON has `domain: pirate.sea`; the table has no column for it.
- **Nothing persists.** No history, no case list, no export of the whole session. That is deliberate for a demo and wrong for a shift.

## Reproduce any step in the CLI

The console and the CLI agree to the decimal on all three samples. To check:

```
pip install -e .   # in each repo
loghawk triage --input samples/openssh-sample.txt --out /tmp/lh
python3 -m beaconhunter analyze docs/demo/captures/dns-tunnel-iodine.pcap --json > /tmp/bh.json
python3 -m beaconhunter explain --json-path /tmp/bh.json
phishscope scan docs/samples/huntington-bank-phish.eml
phishscope explain docs/samples/huntington-bank-phish.eml
```

## Known issues found while writing this tour

1. **`beaconhunter explain` prints a breakdown that contradicts its own score for DNS tunnels.** On the capture above it prints:

   ```
   dns_tunnel 76.7: 10.0.2.30 -> unknown destination:?
   Why it scored 76.7: the engine weights five components, and this is what each one gave (100 x weight x value):
     regularity 0.00 x 0.38 = 0.0; volume 0.00 x 0.17 = 0.0; payload 0.00 x 0.12 = 0.0; rarity 0.00 x 0.13 = 0.0; anomaly 0.00 x 0.20 = 0.0
   ```

   Five components at zero, under a heading that claims to explain 76.7. The cause is in the code, not in the data: `explain._contributions()` walks `beacon.SCORE_WEIGHTS` and reads `row["components"]`, but `dnstunnel` builds its components under different names (`unique_ratio`, `name_length`, `entropy`, `rate`, `record_types`, `qname_length`), so every beacon weight reads a missing key and gets 0.0. The real weights for this score are the six listed in Step 3. A learner who trusts the breakdown learns that a 76.7 finding has no components, which is the opposite of the lesson the tool is trying to teach.
2. **The console's PhishScope table hides which signals argue against the verdict.** Each finding in the payload carries a signed `contribution` (`risky_url +13.992`, `high_risk_link -4.16`, `brand_in_body_offdomain -0.90`, `threat_language -0.35`) and `score_detail.categories` carries the same signs. `render()` in `console/app.js` prints `points`, which is unsigned, so three rows that subtract from the score read as if they add to it. On this sample the table implies eight supporting signals where the engine used five for and three against. The fix is one line: print `contribution` (signed) next to or instead of `points`.
3. **The console's grammar on counts** (`1 flows`, `1 finding(s)`).
4. **The `SERVER` column is empty for `dns_tunnels` rows**, with no `domain` column to carry the information the row actually has.
5. **BeaconHunter's captures README describes a `Load sample capture` button** that the hub console does not have. Either the README means BeaconHunter's own demo page, or it is stale. A reader who follows it to `console.html` will hunt for a button that is not there.
6. **No `explain` anywhere in the console**, although all three CLIs have one and it is the part that teaches. This is the biggest gap against "usable by someone who has never triaged": the console gives a verdict and one reason line, and the reasoning stays in the terminal.

## Provenance

Recorded 23 December 2026, between 23:04 and 23:05 IST, in a cloud browser at a 1280x1400 viewport, against <https://samrudh2006.github.io/soc-suite/console.html> as deployed at that time. The console pins LogHawk, BeaconHunter and PhishScope at build time; if the pins move, re-run the tour and replace the screenshots rather than editing the numbers.
