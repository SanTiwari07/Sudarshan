<div align="center">

<img src="assets/readme/hero.svg" alt="SUDARSHAN — Android banking fraud intelligence" width="100%">

<br>

**Your bank's app has a twin. It looks the same, it asks for the same PIN, and it empties the account in 90 seconds.**<br>
**Sudarshan finds the twin, takes it apart, and tells the bank exactly what to do next.**

<br>

[![Licence: All rights reserved](https://img.shields.io/badge/Licence-All_rights_reserved-2563eb?style=for-the-badge)](LICENSE)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](backend/Dockerfile)
[![React 18](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)](frontend/package.json)
[![Frida 17.16.4](https://img.shields.io/badge/Frida-17.16.4-FF6B00?style=for-the-badge)](docs/02_ANALYSIS/FRIDA_INSTRUMENTATION.md)
[![Rust engine](https://img.shields.io/badge/Rust-static%20engine-b7410e?style=for-the-badge&logo=rust&logoColor=white)](rust-engine)
[![Tests](https://img.shields.io/badge/tests-3%2C889%20passing-16a34a?style=for-the-badge)](docs/10_VALIDATION/TEST_MATRIX.md)
[![Deterministic](https://img.shields.io/badge/risk%20score-deterministic-0b1220?style=for-the-badge)](docs/03_RISK/DETERMINISM.md)

[**Demo video**](https://youtu.be/5nHSm72FVyI) ·
[**The problem**](#it-starts-with-a-text-message) ·
[**What it does**](#enter-sudarshan) ·
[**Screens**](#a-walk-through-the-console) ·
[**Rust engine**](#now-with-a-rust-engine) ·
[**How it thinks**](#how-sudarshan-thinks) ·
[**Architecture**](#architecture) ·
[**India first**](#india-first) ·
[**Then the world**](#then-the-world) ·
[**Run it**](#run-it-yourself)

<br>

<a href="https://youtu.be/5nHSm72FVyI"><img src="https://i.ytimg.com/vi/5nHSm72FVyI/maxresdefault.jpg" alt="Watch the Sudarshan demo video on YouTube" width="480"></a>

[**▶ Watch the demo video (2:26)**](https://youtu.be/5nHSm72FVyI)

<br>

<img src="assets/readme/console-tour.gif" alt="A fake Bank of India app is uploaded and flagged as a bank look-alike with a score of 75, followed by the screen comparison and the score working" width="100%">

<sub>A real recording, not sped up. The file is a harmless copy of the Bank of India app that we built for testing (<a href="harmless-bank-clones">see the others</a>). Sudarshan reads it, says which bank it copies, and shows how it got the score.</sub>

</div>

<br>

## It starts with a text message

It's 9:47 PM. Your phone buzzes.

> **SBI:** *Your YONO KYC has expired. Update within 24 hours to avoid account suspension:* `sbi-kyc-update.apk`

The app you install looks right. It has the same blue, the same logo and the same fonts. It politely asks you to *"enable Accessibility protection to keep your account safe."* You tap **Allow**.

Ninety seconds later, it's over.

<p align="center">
  <img src="assets/readme/heist-timeline.svg" alt="Anatomy of a 90-second heist" width="100%">
</p>

That one permission lets the app read everything on your screen and tap buttons for you. It draws a fake login over your real banking app and catches your PIN. It swallows the OTP text before you see it. Families like **Drinik, Xenomorph, SOVA, Anubis, Cerberus, Hydra, Octo** and **Teabot** have made this routine across India's UPI-first economy.

<sub>The scene is illustrative. The kill chain it follows is the one documented in [Vision](docs/00_PROJECT/VISION.md).</sub>

<br>

## Meanwhile, at the bank

A fraud analyst has **50 suspicious APKs** in the queue, and the tools they have don't help much:

| The tool | What it tells them | What they actually needed |
|:--|:--|:--|
| Antivirus / VirusTotal | *"0 / 70 engines detected this."* It's a fresh build, so nothing has seen it yet. | Is it dangerous **anyway**? |
| Static analyzers | Ten thousand lines of bytecode and a permission list. | **Which bank** is it after? |
| Manual reverse engineering | The right answer, after **4–8 hours** per sample. | The answer **in minutes**. |
| "Just ask an LLM" | A confident verdict that changes each time you ask. | A verdict that **holds up in an audit**. |

Every hour spent on the backlog is an hour the trojan keeps spreading.

### The numbers that shaped the design

Everything below is measured or defined in this repository. Nothing is borrowed from a press release.

| Number | What it means |
|:--|:--|
| **90 seconds** | The window from install to emptied account that the threat model is built around ([Vision](docs/00_PROJECT/VISION.md)). |
| **4 – 8 hours** | The team's estimate for manual reverse engineering of one sample, the cost Sudarshan is meant to remove. |
| **0.3 – 1.8 s** | Reading a whole app without running it, measured on 12 apps from 3 to 49 MB ([Benchmarks](docs/10_VALIDATION/BENCHMARKS.md)). |
| **130 s** | Default dynamic window (`FRIDA_ANALYSIS_DURATION`). Long enough for most triggers, short enough to be honest about sleepers. |
| **< 5 ms** | Time for the risk engine to score a finished case. The score is arithmetic, not inference. |
| **10 banks** | Institutions whose apps Sudarshan can recognise a clone of: SBI, HDFC, ICICI, Axis, PNB, Bank of Baroda, Bank of India, Kotak, IndusInd, Union Bank. |
| **9 of 9** | Real banking trojans flagged in the latest test run, by reading the files only: Anubis, Cerberus, Drinik, FluBot, Hook, Krep, Octo, SharkBot and Teabot ([results](#built-on-real-data)). |
| **4 floors** | Independent rules that refuse a *Safe* verdict you can't defend. |
| **3,889 tests** | Passing on every change: 3,586 Python, 38 Rust and 265 for the console. 2 are skipped and none fail. |

<br>

## Enter Sudarshan

> In Indian tradition, the **Sudarshana Chakra** is a spinning discus that never misses its mark. The name itself means *"auspicious vision"*, or simply *the one that sees clearly*.

Sudarshan is a fraud-intelligence platform for exactly this fight. Give it an APK, or even just the suspicious link, and it answers the three questions a fraud team actually asks:

<table>
<tr>
<td width="33%" align="center">
<h3>Who is targeted?</h3>
Which bank, which app, which customers. It finds visual clones of <b>10 major Indian banks</b> by comparing layouts, colours, text and signing certificates.
</td>
<td width="33%" align="center">
<h3>What can it do?</h3>
OTP interception, fake login overlays, automated transfers, remote control. Every capability is <b>proven with evidence</b>, not guessed.
</td>
<td width="33%" align="center">
<h3>What do we do now?</h3>
A <b>0–100 fraud risk score</b> and a playbook: revoke sessions, block the C2 server, warn customers, export IOCs.
</td>
</tr>
</table>

### Three promises

- **It says "I couldn't see this", never a false "Safe".** A trojan that plays dead in the sandbox doesn't get a clean bill of health. The run is marked `INCOMPLETE_EXERCISE`, the dynamic axis is left out of the score instead of scored as zero, and a safety floor refuses the *Safe* label.
- **The AI never touches the score.** Deterministic code turns evidence into a number. The assistant only explains it, answers from this case's records, and cites them.
- **When it doesn't know, it tells you what to try.** Triggers the run never reached are listed, with a time-warp, a synthetic victim persona and an anti-evasion sequence to coax them out.

<p align="center">
  <img src="assets/readme/risk-ladder.svg" alt="Four risk bands from Safe to Critical, four safety floors that refuse a Safe verdict, and the CH27 triad that forces Critical" width="100%">
</p>

<br>

## How it hunts

<p align="center">
  <img src="assets/readme/pipeline.svg" alt="Decompile, Detonate, Correlate, Score" width="100%">
</p>

1. **Decompile.** A **Rust engine** reads the manifest, the code, the resources and the signer in well under two seconds. It even **repairs APKs that were deliberately corrupted** to crash analysis tools. Then it asks whether the app is pretending to be a bank.
2. **Detonate.** It launches the app inside a **sealed Android sandbox**, with Frida hooks on every sensitive API. An autonomous agent taps through login screens and dialogs to coax out hidden behaviour.
3. **Correlate.** It checks hashes and every contacted domain against VirusTotal, AlienVault OTX and AbuseIPDB, and matches behaviour to known trojan families.
4. **Score.** A **deterministic** engine turns all of that evidence into one Fraud Risk Score. Same APK, same score, every time, and every point traces back to a piece of evidence.

<br>

## Now with a Rust engine

Reading an app used to be the slow part. It started Java twice and walked the whole program in Python. That work now happens in [`rust-engine/`](rust-engine), a small program and library that Python calls.

| App | Size | Python (Androguard) | Rust | Faster by |
|:--|--:|--:|--:|--:|
| VLC | 49.4 MB | 24.5 s | **0.30 s** | 81× |
| KeePassDX | 16.6 MB | 13.1 s | **0.14 s** | 92× |
| Amaze File Manager | 12.3 MB | 6.7 s | **0.10 s** | 67× |
| NewPipe | 10.9 MB | 8.9 s | **0.10 s** | 86× |
| InsecureBankv2 | 3.5 MB | 4.6 s | **0.06 s** | 74× |
| InjuredAndroid | 24.7 MB | 3.0 s | **0.20 s** | 15× |

<sub>One Windows laptop, the same files, the code-reading step only. Across all 11 apps we timed, Rust was 15 to 95 times faster. Full table in <a href="docs/10_VALIDATION/BENCHMARKS.md">Benchmarks</a>.</sub>

- **What moved to Rust:** reading the APK, finding fraud patterns in each class, decoding resources and screens, and comparing colours, layouts and text with the ten banks.
- **What stayed in Python, on purpose:** the web API, the database, the risk score and the reports. They were never slow, and the score is easier to audit in one plain file.
- **If Rust can't read a file, Python takes over.** Androguard and APKTool are still there as the fallback.
- **It expects hostile files.** Memory, time and disk are all limited. More than 16,000 deliberately damaged APKs went through it without a crash or a hang.

<br>

## The one rule Sudarshan never breaks

<table>
<tr>
<td width="50%" valign="top">

### The engine decides
The risk score comes from a **fixed, auditable formula** and nothing else. It is reproducible to the decimal, and safety floors stop a sample from being called *Safe* just because it played dead in the sandbox.

</td>
<td width="50%" valign="top">

### The AI explains
The built-in assistant, **"Ask Sudarshan"**, answers questions like *"Did this app read incoming SMS?"* It answers **only from this case's evidence** and cites the records it used. It can never change the score.

</td>
</tr>
</table>

> Fraud decisions can't rest on a hallucination. So the AI is a translator, never a judge.

<br>

## A walk through the console

Follow an analyst through one investigation, from sign-in to a signed-off report. Every screen is a capture of the running app, taken in December 2026. The bank look-alikes are our own harmless test copies. The Hydra sample is real malware, analysed in September.

<table>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/01_login_page.png" alt="Sign-in screen"><br>
<sub><b>1 · Sign in.</b> Three roles: analyst, SOC lead and admin. Analysts see their own cases and the ones a lead assigns to them.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/02_home_upload.png" alt="Upload page"><br>
<sub><b>2 · Check an app.</b> Drop an APK or paste a link. The six stages then run on their own.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/12_bank_look_alike.png" alt="A case flagged as a bank look-alike"><br>
<sub><b>3 · The verdict, in one sentence.</b> Which bank it copies, how closely, and what to do next.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/14_screen_comparison.png" alt="Side-by-side comparison with the real bank"><br>
<sub><b>4 · The proof.</b> The same colours, the same labels, and how close the other banks came.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/13_score_working.png" alt="The score, part by part"><br>
<sub><b>5 · The score, part by part.</b> Every number can be followed. A check that did not run is marked <i>Not counted</i>, never scored as zero.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/03_case_history.png" alt="Cases list"><br>
<sub><b>6 · Every case, scored.</b> Verdict, risk score, malware family and coverage at a glance.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/15_hydra_case.png" alt="Case page for a Hydra sample"><br>
<sub><b>7 · Real malware.</b> A <i>Hydra</i> banking trojan. The AI summary is labelled as not part of the score.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/05_technical_evidence_hydra.png" alt="Evidence for a Hydra sample"><br>
<sub><b>8 · Its evidence.</b> Screen control, fake login overlays and automated taps, each with its own record.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/06_threat_intel_hydra.png" alt="Threat intelligence view"><br>
<sub><b>9 · Threat intelligence.</b> What was found, which checks ran, and which did not. Here the sandbox was <i>not used</i>, and the page says so.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/07_investigation_chat.png" alt="Ask Sudarshan chat"><br>
<sub><b>10 · Ask Sudarshan.</b> Question the case in plain English. Answers come only from its verified records.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="assets/screenshots/09_batch_scan.png" alt="A finished batch of five apps"><br>
<sub><b>11 · Batch scan.</b> Queue 2–50 APKs at once. Here three bank copies are caught and two ordinary apps are not.</sub>
</td>
<td width="50%" valign="top">
<img src="assets/screenshots/10_discovery_page.png" alt="URL discovery"><br>
<sub><b>12 · URL discovery.</b> Paste the link from the SMS. Sudarshan crawls it in isolation and pulls out any APKs it serves.</sub>
</td>
</tr>
<tr>
<td colspan="2" align="center">
<img src="assets/screenshots/11_report_dossier.png" alt="First two pages of the PDF report" width="80%"><br>
<sub><b>13 · The report.</b> A PDF that opens with the verdict and shows how the score was built. Interactive HTML and a STIX 2.1 bundle are there too.</sub>
</td>
</tr>
</table>

<br>

## How Sudarshan thinks

```mermaid
flowchart TD
    A["APK upload or suspicious link<br/>ZIP magic, size cap, SHA-256"] --> S1["Stage 1: Static<br/>decompile, repair, concealed payloads, YARA"]
    S1 --> V["VIDE: is it pretending to be a bank?<br/>layout, colour, text, signer"]
    V --> S2["Stage 2: Dynamic<br/>sealed sandbox, Frida hooks,<br/>agentic UI explorer"]
    S2 --> Q{"Did the run reach<br/>its fraud triggers?"}
    Q -- "yes" --> S3["Stage 3: Correlate<br/>VirusTotal, OTX, AbuseIPDB,<br/>family matching"]
    Q -- "no" --> X["Dynamic axis left out of the score,<br/>weights renormalised,<br/>verdict INCOMPLETE_EXERCISE"]
    X --> S3
    S3 --> F["Deterministic Risk Engine<br/>FRS = 0.25 STEI + 0.35 BFCI<br/>+ 0.20 Correlation + 0.20 Banking impact"]
    F --> CH{"CH27 triad?<br/>clone + signer mismatch<br/>+ Accessibility abuse"}
    CH -- "yes" --> CR["FRS 95 or more<br/>Critical"]
    CH -- "no" --> FL{"Four safety floors<br/>Would this be called Safe?"}
    FL -- "hid, evaded, or was<br/>never exercised" --> SU["Refused: at least Suspicious"]
    FL -- "no objection" --> B["Band: Safe, Suspicious,<br/>High Risk or Critical"]
    CR --> R["Case file, playbook,<br/>IOC and STIX export"]
    SU --> R
    B --> R
    R --> AI["Ask Sudarshan<br/>explains, cites, never scores"]
```

### Evidence first

Every conclusion is built from numbered, inspectable evidence. The producers below each answer one question, and none of them is a language model.

| Producer | What it asks | Why it matters |
|:--|:--|:--|
| Static analysis (Rust, Androguard as fallback) | Which permissions, components, hard-coded indicators and entropy does the app carry? | The cheap first read of intent. |
| APK repair | Was the file deliberately corrupted to stop analysis? | Rebuilds malformed manifests and string tables, so a trick doesn't end the run. |
| Concealed-payload detection | Is there a second APK or DEX hiding in the assets? | High-entropy blobs next to a thin `classes.dex` are a classic dropper shape. |
| YARA rules | Do decrypted runtime strings match known trojan strings? | Eight rules, aimed at memory, not the packed file. |
| **VIDE** | Is this pretending to be a bank, and is it signed by that bank? | Layout, colour, text and certificate, each judged on its own. |
| Frida 17 hook bundle | What did the app actually do with SMS, overlays, Accessibility and code loading? | Runtime proof beats a permission list. |
| Anti-analysis detector | Did the sample notice the sandbox? | Separates evasion *by the sample* from checks tripped by our own instrumentation. |
| Execution assertions | Which fraud triggers did the run actually reach? | "Not observed" is recorded as *not observed*, not as *not present*. |
| Network capture | Where does it talk to, and what does it send? | mitmproxy HAR capture, flagged when certificate pinning blocks it. |
| Threat intelligence | Has anyone else seen these hashes, domains and IPs? | Independent corroboration, cached 24 hours. |

### The risk score, in one picture

$$\text{FRS} = 0.25 \times \text{STEI} + 0.35 \times \text{BFCI} + 0.20 \times \text{Correlation} + 0.20 \times \text{BankingImpact}$$

STEI is the static threat index. BFCI is the behavioural fingerprint of seven weighted runtime categories, led by Accessibility abuse (0.315) and SMS interception (0.225). Both formulas, the floors and the CH27 rule are documented under [Under the hood](#under-the-hood).

### Where the language model sits, and where it does not

- **It never scores, bands or names a family.** The engine does, and the same APK always gets the same answer.
- **It answers from this case only.** The AI assistant works over an in-memory graph of the case's evidence, with no web access during chat.
- **It treats the APK as hostile.** Every APK-derived string is sanitised, so prompt-injection planted by a malware author can't steer the assistant.
- **It can be switched off.** A circuit breaker degrades the chat gracefully, and scoring never depends on the AI being up.

<br>

## Architecture

```mermaid
graph TB
    subgraph Client_Layer["Presentation Layer (Port 5173)"]
        UI["React 18 SPA (Vite + TailwindCSS)"]
    end

    subgraph Gateway_Layer["Gateway & Orchestrator (Port 8000)"]
        API["FastAPI Gateway"]
        AUTH["JWT / 3-Tier RBAC"]
        QUEUE["Async Job Queue & Batch Worker"]
        RAG["AI Assistant (RAG)"]
        DB[(SQLite / PostgreSQL)]
    end

    subgraph Microservice_Layer["Analysis Engine (Port 8001, internal)"]
        ENG["FastAPI Engine"]
        STATIC["Static Pipeline<br/>Rust engine · APK Repair<br/>Androguard and Apktool as fallback"]
        VIDE_ENG["VIDE Impersonation Engine"]
        DYNAMIC["Frida Sandbox Controller<br/>+ Agentic UI Explorer"]
        RISK["Deterministic Risk Engine<br/>risk_engine.py · bfci_scorer.py"]
    end

    subgraph Sidecar_Layer["Support Sidecars"]
        MOBSF["MobSF (optional)"]
        MITM["mitmproxy HAR capture"]
    end

    subgraph Sandbox_Layer["Android Sandbox"]
        ADB["ADB bridge"]
        FRIDA["frida-server 17.16.4"]
        GUEST["Android guest (Genymotion / AVD)"]
    end

    UI -->|HTTPS + JWT| API
    API --> AUTH & QUEUE & RAG & DB
    QUEUE -->|internal token| ENG
    ENG --> STATIC & VIDE_ENG & DYNAMIC & RISK
    STATIC -.-> MOBSF
    DYNAMIC --> MITM & ADB & FRIDA
    FRIDA --> GUEST
```

| Layer | Built with |
|:--|:--|
| Console | React 18, Vite, TailwindCSS |
| Gateway | Python 3.11, FastAPI, JWT with three-tier RBAC, SQLite or PostgreSQL |
| Static engine | **Rust**: a command-line program that reads and decodes APKs, and a library Python calls for the bank comparison |
| Analysis engine | A separate FastAPI microservice on Ubuntu 24.04. Androguard and APKTool 2.10.0 are the fallback, and JADX 1.5.1 is optional |
| Runtime analysis | Frida 17.16.4 (compiled `frida-java-bridge` bundle), ADB, mitmproxy, a Genymotion or AVD guest |
| Visual impersonation | Tree-edit distance and CIEDE2000 in Rust, RapidFuzz, and a fail-closed signer registry |
| Scoring | Plain Python, no model in the loop, covered by determinism tests |
| Assistant | A large language model over a retrieval index of the case's own evidence, with a circuit breaker |
| Delivery | Docker Compose, plus a hardened Compose file |

| Folder | What lives there |
|:--|:--|
| [`backend/`](backend) | FastAPI gateway, auth, case store, batch queue, RAG assistant |
| [`analysis-engine/`](analysis-engine) | Static and dynamic analysis microservice, Frida and ADB drivers |
| [`rust-engine/`](rust-engine) | Rust static engine: APK reading, resource decoding and bank comparison |
| [`shared/`](shared) | Core library: risk engine, BFCI v2, VIDE, Frida hooks |
| [`frontend/`](frontend) | React 18 + Vite analyst console |
| [`tests/`](tests) | Unit and integration suites |
| [`scripts/`](scripts/README.md) | Setup, health and database commands, plus validation tools |
| [`VIDE/`](VIDE/README.md) | Reference bank app designs used by the look-alike check |
| [`harmless-bank-clones/`](harmless-bank-clones) | Safe look-alike apps to try a scan with |
| [`deploy/`](deploy) | Container security profile |
| [`assets/`](assets) | Images used in this README |
| [`docs/`](docs/README.md) | Code-verified documentation portal |

More: [System Architecture](docs/01_ARCHITECTURE/SYSTEM_ARCHITECTURE.md) · [Codebase Map](docs/01_ARCHITECTURE/CODEBASE_MAP.md) · [Data Flow](docs/01_ARCHITECTURE/DATA_FLOW.md)

<br>

## Built on real data

Sudarshan is validated on real malware and real clean apps, not on hand-written fixtures.

| What | Source |
|:--|:--|
| **Labelled validation corpus** | 23 APKs. **9 real banking trojans** (Anubis, Cerberus, Drinik, FluBot, Hook, Krep, Octo, SharkBot, Teabot), **5 everyday apps** (Amaze File Manager, Fossify Calculator, KeePassDX, NewPipe, VLC) and **9 security practice apps** (four OWASP UnCrackable builds, AndroGoat, DamnVulnerableBank, InjuredAndroid, InsecureBankv2, MSTG-Android-Java). |
| **Reproducible results** | `scripts/validate_corpus.py` scores the corpus using static analysis only. The committed `scripts/corpus_expectations.json` stores the scores and a digest for the first 17 of these apps, so `--check` fails if a change moves any of them. The malware APKs themselves are gitignored. |
| **Threat intelligence** | VirusTotal, AlienVault OTX and AbuseIPDB, queried live. VirusTotal is held to 4 requests a minute with a 24-hour cache. |
| **Runtime behaviour** | Frida 17 hooks on a real Android guest. Events come from the running app, not from a simulator. |
| **Impersonation baselines** | Ten lab UI baselines ship in the repo, and the signer registry covers twelve banking packages. |

### Latest test run: 23 September 2026

All 23 apps were read, not run, with no threat-intelligence lookups. An app counts as flagged when it lands above *Safe*.

| Group | Apps | Flagged | Result |
|:--|:-:|:-:|:--|
| **Real banking trojans** | 9 | **9** | 4 *High Risk*, 5 *Suspicious* |
| **Everyday apps** | 5 | **0** | All *Safe* |
| **Security practice apps** | 9 | **2** | 7 *Safe*, 2 *Suspicious* |

The two false alarms are DamnVulnerableBank and MSTG-Android-Java. Both are built to be insecure, not malicious. Sudarshan could not see enough of their code, so it would not call them safe.

This is a small test set, so it shows what happened on these 23 apps, not a detection rate for every app. The 14 harmless apps were run again on 30 December 2026, and again only two were flagged. The trojans were not run again. [Every score from the September run](docs/99_HISTORY/legacy_docs/reference/evaluation/CORPUS_STATIC_VALIDATION.md) is in the repository.

None of the 9 trojans reaches *Critical* on static evidence alone. A *Critical* verdict needs a runtime proof or a confirmed bank clone, which is deliberate.

What is **assumed, and says so wherever it is used**:

- **Bank signer allowlists are not provisioned.** The registry ships with deliberately empty allowlists and fails closed, so an unprovisioned package has its identity claim rejected. Operators add the real bank certificates.
- **The wider UI corpus is external.** Without `BANKING_BASELINE_CORPUS_DIR`, attribution tests skip and only the ten lab baselines are used.
- **The family label is a pattern match, not a certificate.** A *Hydra* label means the behaviour matched a documented Hydra rule, as the evidence page shows.

<br>

## India first

Sudarshan starts in India because that is where bank fraud arrives as an **SMS link to a sideloaded APK**, and where a UPI-first customer base makes a 90-second heist cheap to run. It was built around how that fraud actually works.

- **The bank is the user.** The three roles (analyst, SOC lead, admin) map to a fraud-ops team, and the output is a playbook a team can run: revoke sessions, block the C2, update WAF rules, warn customers.
- **Indian banks, by name.** Ten institutions are covered by the impersonation engine, and the targeting score looks for Indian banking packages.
- **The lure is the clue.** KYC expiry, account suspension and tax-refund messages are what the families really send, so URL discovery starts from the link in the SMS, not from the APK.
- **Evidence a bank can hand on.** Reports export as PDF, interactive HTML and **STIX 2.1**, and every export is written to a ledger.

**Where it could plug in next.** These are directions, not partnerships:

| Where | How Sudarshan could fit |
|:--|:--|
| A bank's fraud-ops or SOC queue | Batch scan of reported APKs, with a case per sample and a ranked backlog. |
| Threat-sharing between institutions | STIX 2.1 bundles and IOC lists as a common currency for C2 domains and hashes. |
| Customer protection | Verdicts and signer mismatches feeding advisories or app-store takedown requests. |

<br>

## Then the world

The banking-trojan playbook is global. Accessibility abuse, overlay phishing, SMS interception and automated transfers are how Anatsa, Octo and SharkBot work everywhere, not only in India.

What is specific to India is mostly data, not engine code:

- **The bank registry:** package names, UI baselines and signer certificates.
- **The targeting list:** which banking packages count towards the banking-impact score.
- **The playbook wording:** which actions a bank's team is told to take.

What does not change from one country to the next is the engine: static and dynamic collection, the BFCI behavioural fingerprint, the four safety floors and the deterministic score. Adding another country's banks is a registry exercise, not a rewrite.

<br>

## Run it yourself

> [!WARNING]
> Sudarshan's dynamic engine **runs live malware**. Run it only on a machine you control, with the Android sandbox isolated as described in [Sandbox Containment](docs/05_SECURITY/SANDBOX_CONTAINMENT.md).

**You'll need:** Docker Desktop 4.20+ (Compose v2). For dynamic analysis you'll also need an Android emulator (Genymotion or an AVD).

```bash
git clone https://github.com/SanTiwari07/Sudarshan.git
cd Sudarshan
cp .env.example .env          # set JWT_SECRET_KEY; add AI assistant / VirusTotal keys if you have them
docker compose up -d
```

Then open **http://localhost:5173** for the console. API docs live at http://localhost:8000/docs.

On Windows, one command checks your dependencies and ports, then starts everything:

```powershell
.\start.ps1
```

Full guide: [How to Run](docs/06_OPERATIONS/HOW_TO_RUN.md) · [Troubleshooting](docs/06_OPERATIONS/TROUBLESHOOTING.md)

<br>

## What it cannot do yet

No sandbox catches everything. Here is where Sudarshan's edges are, and what it does at each one:

- **Sleeper malware.** A trojan that waits for a timer, an OTP SMS or a bank app in the foreground won't fire in a 130-second run. The run is marked `INCOMPLETE_EXERCISE`, confidence is halved, and the static evidence floor keeps it from being labelled *Safe*. The time-warp and synthetic-persona endpoints can coax some of it out.
- **Sandbox evasion.** A sample that fingerprints the emulator and stops has defeated observation. The verdict says it *resisted analysis*, not what it would have done.
- **Partial UI coverage.** The explorer reaches a bounded number of screens. Flows behind real authentication or a payment step may never be seen, and "not observed" is not "not present".
- **Certificate pinning.** Pinned traffic can't be read by the mitmproxy capture.
- **Second-stage payloads.** A dropped payload is dumped and recorded, but re-analysing it is still manual.
- **One device, one sample.** Dynamic runs on a single emulator are serialised, so throughput is bounded by the number of emulators.
- **Threat-intel quotas.** VirusTotal is rate-limited to 4 requests a minute, backed by a 24-hour cache.
- **The assistant needs a key.** Without an AI assistant key the agentic explorer falls back to a deterministic planner and taps far fewer screens. The run completes but the evidence is thinner.
- **Experimental and partial.** WebView and JavaScript overlay capture is experimental and needs a live device. MobSF enrichment is optional.

See [Known Limitations](docs/05_SECURITY/KNOWN_SECURITY_LIMITATIONS.md) and [Feature Status](docs/10_VALIDATION/FEATURE_STATUS.md).

### Next

These come from the remediation notes in the docs. They are directions, not promises.

- Longer soak windows on a pool of dedicated devices, and per-family trigger playbooks driven from the investigation manifest.
- A less detectable guest: physical hardware or a hypervisor-level introspection path. Corellium and Waydroid providers are registered as placeholders only.
- Automated re-analysis of dropped second-stage payloads.
- A wider impersonation corpus, with real bank signer certificates provisioned in the registry.
- More validated trojan families in the labelled corpus.

<br>

## Under the hood

For the curious, the reviewers and the reverse engineers. Click any section to expand it.

<details>
<summary><b>The Fraud Risk Score, formula by formula</b></summary>

<br>

$$\text{FRS} = 0.25 \times \text{STEI} + 0.35 \times \text{BFCI} + 0.20 \times \text{Correlation} + 0.20 \times \text{BankingImpact}$$

**STEI, the Static Threat Evaluation Index**

$$\text{STEI} = 0.60 \times \text{CT} + 0.20 \times \text{BT} + 0.10 \times \text{PR} + 0.05 \times \text{OB} + 0.05 \times \text{IR}$$

- **CT, Credential Theft:** Accessibility abuse (+40), SMS interception (+35), overlay window (+25)
- **BT, Banking Targeting:** matched Indian banking packages or a VIDE clone hit (+35 to +85)
- **PR / OB / IR:** permission risk, obfuscation, hardcoded C2 infrastructure

**Risk bands** (from `risk_engine.py`)

| Score | Band | Typical response |
|:--|:--|:--|
| 0 – 30 | `Safe` | No fraud indicators |
| 30 – 60 | `Suspicious` | Quarantine and review |
| 60 – 89 | `High Risk` | Block and notify customers |
| 89 – 100 | `Critical` | Active trojan: revoke sessions, block C2 |

A confirmed signer impersonation, a critical visual cluster or the CH27 triad also set the band to `Critical`.

**The four safety floors.** None of them invents a score. Each refuses a `Safe` verdict, raising it to `Suspicious`, in a case where "safe" can't be defended:

1. **Visibility.** A concealed payload exists and the sandbox never observed it run.
2. **Static evidence.** Static analysis found strong fraud capability.
3. **Evasion.** Sample-attributed anti-analysis or emulator fingerprinting was seen and the run was inconclusive. Checks tripped by our own harness are filtered out first.
4. **Incomplete exercise.** No fraud trigger condition was reached, so the verdict becomes `INCOMPLETE_EXERCISE`.

**Copies of a bank.** An app whose screens match one of the ten banks is raised to as much as 75, depending on how close the match is, even if nothing else looks wrong.

**Parts that say nothing are left out.** An inconclusive sandbox run is excluded from the score, and the remaining weights are renormalised, instead of counting as a confident zero. The same goes for threat databases when VirusTotal has never seen the file: a brand-new app is unknown, not clean. If another source found enough to raise the score, that still counts.

**The CH27 on-device fraud triad.** Visual clone confidence > 0.85, a signer mismatch and Accessibility abuse together escalate straight to **FRS ≥ 95 (Critical)**. Each signal alone is defensible, such as a skinned theme, a re-signed build or a screen reader. All three together is the full automated-transfer kill chain.

More: [Risk Engine](docs/03_RISK/RISK_ENGINE.md) · [STEI](docs/03_RISK/STEI.md) · [Determinism](docs/03_RISK/DETERMINISM.md)
</details>

<details>
<summary><b>BFCI v2, the behavioural fingerprint</b></summary>

<br>

Runtime behaviour is scored across seven weighted categories (Σw = 1.0), with log-scaled volume and a bonus for temporal attack chains.

| Behaviour | Weight | What Frida watches |
|:--|:--:|:--|
| Accessibility | `0.315` | Screen scraping, tap injection, keylogging |
| SMS interception | `0.225` | `SMS_RECEIVED`, `SmsManager.sendTextMessage` |
| Overlay phishing | `0.180` | `WindowManager.addView`, `TYPE_APPLICATION_OVERLAY` |
| Code execution | `0.100` | `DexClassLoader`, `Runtime.exec` |
| Banking targeting | `0.090` | Foreground monitoring of banking apps |
| C2 network | `0.045` | Exfiltration sockets and POSTs |
| Persistence | `0.045` | Device admin, boot receivers, icon hiding |

More: [BFCI](docs/03_RISK/BFCI.md) · [Frida Instrumentation](docs/02_ANALYSIS/FRIDA_INSTRUMENTATION.md)
</details>

<details>
<summary><b>VIDE, catching the bank look-alikes</b></summary>

<br>

The **Visual Impersonation Detection Engine** asks *"Is this pretending to be a bank?"* along four independent axes:

1. **Layout AST:** tree-edit distance between decompiled layouts and real bank screens
2. **Colour:** CIEDE2000 ΔE against official brand palettes
3. **Text:** RapidFuzz similarity on labels and login prompts
4. **Signer registry:** the certificate must match the real bank's key, and it fails closed

Attribution needs exclusive evidence. When the margin between two banks is too small, VIDE reports `ambiguous` with a reason instead of guessing.

**Protected institutions:** SBI · HDFC · ICICI · Axis · PNB · Bank of Baroda · Bank of India · Kotak · IndusInd · Union Bank

More: [Visual Impersonation](docs/02_ANALYSIS/VISUAL_IMPERSONATION.md)
</details>

<details>
<summary><b>The agentic sandbox explorer</b></summary>

<br>

Many trojans do nothing until you reach the login screen. So Sudarshan drives the app with an agent that sees through a **5-level perception hierarchy**: UI Automator XML, activity lifecycle, Frida hook signals, logcat, and an OCR/vision fallback for Flutter or canvas UIs. It classifies screens into 17 semantic types (such as `BANKING_LOGIN`, `OTP_ENTRY` and `PERMISSION_REQUEST`) and keeps a screen graph so it never loops. A 15-stage fraud goal graph tracks what has been confirmed, and a goal with no available instrument reports `UNSUPPORTED` rather than `FAILED`.

More: [Agentic Exploration](docs/02_ANALYSIS/AGENTIC_EXPLORATION.md) · [Dynamic Analysis](docs/02_ANALYSIS/DYNAMIC_ANALYSIS.md)
</details>

<details>
<summary><b>Ask Sudarshan, the grounded AI assistant</b></summary>

<br>

- A large language model (a primary model, with a second one as the fallback) over an in-memory **investigation graph** of the case's evidence, with no web access during chat
- Every APK-derived string is **sanitised** to defuse prompt-injection planted by malware authors
- A 3-state **circuit breaker** degrades gracefully, and scoring never depends on the AI being up
- Answers follow a fixed 7-section forensic template

More: [AI Investigation](docs/04_AI/AI_INVESTIGATION.md) · [Prompt Sanitization](docs/04_AI/PROMPT_SANITIZATION.md) · [AI Safety](docs/04_AI/AI_SAFETY.md)
</details>

<details>
<summary><b>Sandbox containment</b></summary>

<br>

The dynamic engine executes malware, so isolation is enforced in code and not only by convention.

- An **ADB gateway** is the single choke point and blocks `tcpip`, `usb`, `pair`, `unpair`, `kill-server` and `start-server`.
- Under `SUDARSHAN_ENV=production` with `SANDBOX_CONTAINMENT_STRICT=true`, the containment policy **fails closed** if the host network is exposed.
- The gateway returns 503 for dynamic analysis unless `SUDARSHAN_ALLOW_GATEWAY_DYNAMIC` is set. It is off by default.
- URL discovery crawls the target in isolation and validates candidates before ingesting any APK.

More: [Sandbox Containment](docs/05_SECURITY/SANDBOX_CONTAINMENT.md) · [Threat Model](docs/05_SECURITY/THREAT_MODEL.md) · [Security Model](docs/05_SECURITY/SECURITY_MODEL.md)
</details>

<details>
<summary><b>Trojan families it knows</b></summary>

<br>

| Family | Signature move |
|:--|:--|
| **Drinik** | Income-tax refund phishing, SMS OTP theft |
| **Xenomorph** | Automated Transfer System (ATS), overlays |
| **SOVA** | Cookie theft, 2FA interception, VNC streaming |
| **Anubis** | SMS interception, audio recording, ransomware lock |
| **Cerberus** | Authenticator OTP theft, PII harvesting |
| **Hydra** | PIN / pattern bypass, SMS exfiltration |
| **Octo / Coper** | Remote control behind a black-screen overlay |
| **Teabot** | Live screen streaming, keylogging |
</details>

<details>
<summary><b>API, configuration and tests</b></summary>

<br>

**Key endpoints** (full OpenAPI at `http://localhost:8000/docs`)

| Method | Endpoint | Purpose |
|:--|:--|:--|
| `POST` | `/api/v1/auth/login` | Get a JWT |
| `POST` | `/api/v1/analyze/async` | Queue an APK |
| `GET` | `/api/v1/status/{job_id}` | Poll progress |
| `GET` | `/api/v1/cases/{sha256}` | Full case record |
| `POST` | `/api/v1/batches` | Submit 2–50 APKs |
| `POST` | `/api/v1/chat` | Ask Sudarshan |
| `GET` | `/api/v1/analysis/{session_id}/suggestions` | Triggers the run did not reach |
| `POST` | `/api/v1/analysis/{session_id}/time-warp` | Advance the guest clock |
| `GET` | `/api/v1/report/pdf/{sha256}` | Executive PDF |
| `GET` | `/api/v1/report/stix/{sha256}` | STIX 2.1 bundle |

**Essential environment variables:** `JWT_SECRET_KEY` (required), `DATABASE_URL` (PostgreSQL, otherwise SQLite), `ANALYSIS_ENGINE_INTERNAL_TOKEN`, `GEMINI_PRIMARY_API_KEY` (AI assistant), `VIRUSTOTAL_API_KEY`, `FRIDA_ANALYSIS_DURATION` (default 130 s). The full list is in [Environment](docs/06_OPERATIONS/ENVIRONMENT.md).

**Tests:** every change runs `tests/unit` (2,392) and `backend/tests` (1,196) on Python 3.11 with SQLite and PostgreSQL, plus 38 Rust and 265 console tests. Last run, 31 December 2026: 3,586 Python tests passed, 2 skipped, 0 failed. The 16 tests in `tests/integration` are run separately.

```powershell
$env:JWT_SECRET_KEY="test_key_for_testing_123456789012345678901234567890"
.venv\Scripts\python -m pytest tests/unit backend/tests -q
cargo test --release --workspace --manifest-path rust-engine/Cargo.toml
npm --prefix frontend test
```

More: [API Reference](docs/07_API/API_REFERENCE.md) · [Testing](docs/08_DEVELOPMENT/TESTING.md) · [Feature Status](docs/10_VALIDATION/FEATURE_STATUS.md)
</details>

<br>

## Keep reading

| If you want to… | Start here |
|:--|:--|
| Understand *why* Sudarshan exists | [Vision](docs/00_PROJECT/VISION.md) · [Project Context](docs/00_PROJECT/PROJECT_CONTEXT.md) |
| Check what's real vs. planned | [Ground Truth](docs/00_PROJECT/GROUND_TRUTH.md) · [Feature Status](docs/10_VALIDATION/FEATURE_STATUS.md) |
| Run or deploy it | [How to Run](docs/06_OPERATIONS/HOW_TO_RUN.md) · [Deployment](docs/06_OPERATIONS/DEPLOYMENT.md) |
| Audit the scoring | [Risk Engine](docs/03_RISK/RISK_ENGINE.md) · [Determinism](docs/03_RISK/DETERMINISM.md) |
| Contribute | [CONTRIBUTING.md](CONTRIBUTING.md) · [Development Guide](docs/08_DEVELOPMENT/DEVELOPMENT_GUIDE.md) |

<br>

## Credits

No external fraud statistics are quoted on this page. Every number above comes from the code, the tests or the committed validation files.

- **Static engine:** [Rust](https://www.rust-lang.org/) and [PyO3](https://pyo3.rs/)
- **Instrumentation and analysis:** [Frida](https://frida.re/), [Androguard](https://github.com/androguard/androguard), [APKTool](https://ibotpeaches.github.io/Apktool/), [JADX](https://github.com/skylot/jadx), [mitmproxy](https://mitmproxy.org/)
- **Threat intelligence:** [VirusTotal](https://www.virustotal.com/), [AlienVault OTX](https://otx.alienvault.com/), [AbuseIPDB](https://www.abuseipdb.com/)
- **Matching:** [RapidFuzz](https://github.com/rapidfuzz/RapidFuzz) for strings, and the CIEDE2000 colour-difference formula (Sharma, Wu and Dalal, 2005)
- **Exchange format:** [STIX 2.1](https://oasis-open.github.io/cti-documentation/) from OASIS
- **Platform:** [FastAPI](https://fastapi.tiangolo.com/), [React](https://react.dev/)
- **Validation samples:** open-source benign apps and the OWASP UnCrackable apps, plus the labelled malware corpus held locally and gitignored

<br>

<div align="center">

**Built for defenders.** Sudarshan is for fraud teams, SOCs and researchers, used only in isolated, authorised environments.

© 2026 Sanskar Tiwari, Shambhavi Patil and Srujan Satav. All rights reserved. You may view this project, but you need our written permission to use any part of it. Earlier versions stay under the MIT License. See [LICENSE](LICENSE).

<br>

<img src="frontend/public/brand/sudarshan-mark-colour.png" alt="Sudarshan mark" width="56">

<sub><b>Sudarshan</b> · <i>The one that sees clearly.</i></sub>

</div>
