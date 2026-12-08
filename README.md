<div align="center">

# 🛡️ MailShield AI

### Every email, cross-examined. Every verdict, explained.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![Tests](https://img.shields.io/badge/Tests-84%20passing-success?style=for-the-badge)

**AI-powered email threat detection and forensic analysis** —
paste an email or upload a `.eml` file, and MailShield returns one
explainable hybrid verdict built from header forensics, link and
attachment analysis, threat-intelligence feeds, and a machine-learning
classifier — with every reason listed and a forensic PDF to download.

[🚀 Live Demo](https://mailshield-web.vercel.app) •
[🔎 What It Detects](#-what-it-detects) •
[📸 Screenshots](#-screenshots) •
[📊 Evaluation](#-evaluation) •
[🛠️ Run It Locally](#️-run-it-locally) •
[🧪 Tests](#-tests)

</div>

---

## 🌐 Live Demo

**[mailshield-web.vercel.app](https://mailshield-web.vercel.app)** — the
working analyst dashboard, deployed from this repo. Load the
**PayPal phishing** sample and hit **Analyse email**: you will get the
**95 / PHISHING** verdict shown in [Screenshots](#-screenshots) below.
Four samples are built in — two phishing, two legitimate — so every
number in this README can be reproduced in the browser.

Backend: [`mailshield-backend-qsgo.onrender.com`](https://mailshield-backend-qsgo.onrender.com) ·
Health check: [`/health`](https://mailshield-backend-qsgo.onrender.com/health)
returns `"ml_model": "loaded"` — the hosted ML model is trained during
the Render build (see [How It Works](#-how-it-works)).
*(Free-tier hosting: the first request after idle can take ~50
seconds, and the threat-feed index finishes loading in the background
shortly after startup.)*

> **Origin — SIH26106.** MailShield AI was built from Smart India
> Hackathon problem statement **SIH26106** (Ministry of Home Affairs,
> National Cyber Crime Training Centre, Blockchain & Cybersecurity).
> Idea submissions for SIH 2026 closed in **October 2026**, so this is
> **not** a live SIH 2026 submission. The project is maintained for
> GitHub, college internal selection, and SIH 2027 preparation.

---

## 🔎 What It Detects

No single signal decides a verdict. MailShield runs independent
evidence modules and combines them into one hybrid score —
**rules 0.50 / ML 0.35 / anomaly 0.15** — with every contributing
reason printed next to the result.

| Area | What is checked |
|------|-----------------|
| **Header forensics** | SPF / DKIM / DMARC results, From vs Reply-To mismatch, spoofed-sender detection, Return-Path anomalies, Received chain |
| **DMARC alignment & ARC** | DMARC evaluated the RFC way — a mechanism only counts if it *aligns* with the From domain — plus an ARC chain summary (informational, 0 points: the receiver's result already scores the same evidence) |
| **Received timing & origin** | Future-dated hops, negative delays and multi-day gaps in the Received chain (informational), and a passive, cached ip-api.com geolocation of the originating IP |
| **URL analysis** | IP-literal hosts, URL shorteners, punycode, look-alike / typosquatted domains, display-text vs href mismatch, plain-HTTP login links |
| **Homograph detection** | Unicode UTS #39 confusable skeletons catch Cyrillic / Greek / fullwidth look-alike domains imitating protected brands — a brand's genuine domain never flags itself |
| **Threat feeds** | Every analysed URL (including QR-decoded ones) is matched locally against cached copies of the **OpenPhish** community feed and the **Phishing.Database** active-links list (~789k entries combined, 6-hour TTL, fail-open). PhishTank's full feed is deliberately not used — it requires an API key, and MailShield takes no API keys |
| **QR codes (quishing)** | QR codes decoded from image and PDF attachments (zxing-cpp + PyMuPDF); decoded links flow into the same URL analysis, labelled with source `qr` |
| **Redirects & landing pages** | Link destinations followed server-side (max 5 hops, ~4 s budget, size cap, no JavaScript) and the landing page inspected for credential-harvest signals: password fields, forms posting to a different domain, brand impersonation. SSRF-guarded — private / loopback / link-local targets are refused, and URLs already matched by a threat feed are never fetched |
| **Attachment triage** | Static inspection only — dangerous and double extensions, archive contents, Office macros (including `vbaProject.bin`), PDF active content. Nothing is ever executed |
| **BEC / payment-fraud intent** | Bank-detail changes, wire and gift-card requests, payroll diversion, secrecy pressure, and executive-impersonation framing backed by a free-mail or diverted-reply sender. Signals carry evidence snippets; a stateless tool sees one message, so no sender-history claims are ever made |
| **ML classifier** | TF-IDF + Logistic Regression trained on the Nazario phishing corpus and SpamAssassin ham (see [Evaluation](#-evaluation)). The model binary is not committed — the hosted backend trains it during its Render build |
| **Forensic outputs** | Downloadable forensic PDF (evidence block with SHA-256 of the email and each attachment, chain-of-custody, defanged IOC list, MITRE ATT&CK T1566 mapping) and one-click IOC export as defanged **CSV** or a **STIX 2.1** bundle |

Two further capabilities ship **off by default**:

- **LLM explanation** (`POST /explain/email`, `/explain/eml`) — Google
  Gemini narrates a finished analysis in plain language. It is enabled
  only when the operator sets `GEMINI_API_KEY` in the environment (on
  the hosted service it is **not set**, and the endpoint says so). The
  prompt is built only from the structured findings — never the raw
  email — and the explainer has no path into scoring.
- **Transformer second opinion** — a pre-trained DistilBERT-class
  phishing classifier can be enabled with `SECOND_OPINION_MODEL` plus
  the extra dependencies in `backend/requirements-ml.txt`. Advisory
  only: it is attached to the response *after* the verdict and never
  feeds the hybrid score. Off by default everywhere, including the
  hosted deployment.

**Out of scope:** deep attachment sandboxing (see
[Architecture Decisions](#-architecture-decisions)), a full indicator
correlation graph, and live mailbox / Gmail integration.

---

## 📸 Screenshots

All screenshots are from the live app, using its own built-in sample
emails — the same inputs behind the sample table in
[Evaluation](#-evaluation).

### The analyser — a phishing sample, loaded and ready

<img src="docs/screenshots/analyser-home-paypal-sample.png" alt="Analyser home: PayPal phishing sample loaded in the input box, sample buttons and LIVE backend badge" width="900">

The starting point: four built-in samples (two phishing, two
legitimate), a paste box, and `.eml` upload. The loaded PayPal sample
is already damning in its raw headers — the `Authentication-Results`
line in the paste box shows `spf=fail`, `dkim=none` and `dmarc=fail`
before any analysis runs. The green **LIVE** badge (top right) is the
dashboard's view of the backend health check.

### PayPal phishing — 95, PHISHING

<img src="docs/screenshots/paypal-result-phishing.png" alt="PayPal sample result: score 95 PHISHING with component bars and the Why this verdict reason list" width="900">

The verdict and its arithmetic, side by side: **95 / 100, PHISHING**,
from Rules **90 × 0.5** + ML **100 × 0.35** + Anomaly **100 × 0.15**.
Below, *Why this verdict* lists every reason with its source and
points — the ML classifier at +100 (its held-out phishing probability
for this message is 0.9975; the dashboard rounds it to 100%),
urgency / credential-request / threat language from the anomaly
module, then the header and URL evidence: SPF and DMARC failed, the
login link's host is a bare IP address, and the link text claims
`paypal.com` while pointing somewhere else entirely.

### Header forensics — where the spoof falls apart

<img src="docs/screenshots/paypal-result-detail.png" alt="PayPal sample detail: header forensics table with DMARC alignment failure and the URL analysis card" width="900">

Scrolling the same result: the **Header forensics** table. The row
worth learning is `dmarc_alignment` — it explains *why* DMARC fails
here in one sentence: neither SPF nor DKIM both passes **and aligns**
with the From domain (`paypa1-secure-login.com`), because a mechanism
passing for an unrelated domain does not satisfy DMARC. Under it, the
**URL analysis** card scores the single link at 60 points with its
three flags: `IP_HOST`, `DISPLAY_MISMATCH`, and plain `HTTP`.

### The contrast — GitHub digest, 34, LIKELY LEGITIMATE

<img src="docs/screenshots/github-legit-result.png" alt="GitHub digest sample result: score 34 LIKELY LEGITIMATE with all header checks passing" width="900">

The same pipeline, pointed the other way. The ML classifier *alone*
would flag this genuine GitHub digest (69% phishing probability —
short modern mail is its known weakness), but every header check
passes (`SPF: pass`, `DKIM: pass`, `DMARC: pass`, alignment PASS,
origin IP 140.82.112.3), so the hybrid verdict lands at **34, LIKELY
LEGITIMATE**. The one rules hit is real and explained: a REDIRECT
reason (+20) because the `github.com/notifications` landing page
contains a password field — true, visible, and not enough on its own
to condemn the message. That is the point of a hybrid system.

---

## 📊 Evaluation

Only real measured numbers are reported — no invented accuracy
figures. Raw output lives in `ml/metrics.json` (generated by
`ml/evaluate.py`); full methodology and limitations in `ml/README.md`.

**Dataset.** Nazario Phishing Corpus (phishing) + SpamAssassin public
corpus (legitimate), deduplicated by full SHA-256 hash of subject +
body *before* splitting: **6,048 emails** (3,324 phishing / 2,724
legitimate), with **1,189 duplicates removed** and 86 empty messages
skipped. Features: TF-IDF word n-grams (1,2), max 15,000, subject +
body only.

**Three splits, three levels of honesty** (evaluated 2026-11-19).
The random split is the optimistic view; the temporal and
sender-domain group splits are harder and closer to how a model
actually meets new mail.

| Split | Logistic Regression F1 | XGBoost F1 | LR false-positive rate |
|-------|------------------------|------------|------------------------|
| Random stratified (80/20) | **0.9932** | 0.9887 | 0.0055 |
| Temporal (oldest 80% → newest 20%) | **0.9613** | 0.9706 | 0.0000 |
| Group by sender domain (no domain on both sides) | **0.9955** | 0.9909 | 0.0118 |

Logistic Regression is the selected model. Read the temporal row
with its caveat: its test slice is **1,208 phishing vs 1 legitimate**
message — SpamAssassin ham is from 2002–2003 while the Nazario corpus
extends years later, so a date-ordered split puts almost only
phishing in the newest slice. Its precision and false-positive rate
rest on that single legit message and should never be quoted without
this context; the warning is also recorded inside `ml/metrics.json`.

**Earlier published run.** The first evaluation (2026-11-18, 5,778
emails, deduplication by 400-character text prefix, random stratified
split) measured LR **F1 0.9943** — kept here, labelled as what it is:
an earlier random-split result on a slightly different dataset, not
a separate claim about modern mail.

**Held-out samples.** The four demo samples were checked against the
training corpora and are **not in them** (overlap check:
`ml/evaluate_heldout.py`). Their ML phishing probabilities, and the
live hybrid verdicts they produce:

| Sample | ML probability | Live hybrid score | Verdict |
|--------|---------------|-------------------|---------|
| PayPal phishing | 0.9975 | **95** | Phishing |
| Bank KYC phishing | 0.9411 | **83** | Phishing |
| CUTM exam mail (legit) | 0.7606 | **27** | Likely legitimate |
| GitHub digest (legit) | 0.6949 | **34** | Likely legitimate |

The legit rows are the honest centre of this project: on text alone
the classifier flags both genuine messages (0.76 and 0.69 — above any
0.5 threshold), because 2002–2007 training corpora make short modern
mail look foreign. Clean headers, aligned DMARC and clean links are
what pull the hybrid verdicts into the legitimate band. No split of
the old corpora measures performance on modern legitimate mail — a
self-built, consented modern legitimate test set is the top
evaluation upgrade still outstanding.

---

## 🧠 How It Works

```mermaid
flowchart LR
    A[Paste email / upload .eml] --> B[FastAPI backend]
    B --> C[Email parser]
    C --> D[Header forensics<br/>SPF / DKIM / DMARC + alignment + ARC<br/>Received timing + IP geolocation]
    C --> E[URL pipeline<br/>lexical flags + homograph skeletons<br/>threat feeds + QR decoding + redirects]
    C --> F[Attachment triage<br/>extensions / archives / macros / PDF]
    C --> G[BEC + anomaly signals]
    C --> H[ML classifier<br/>TF-IDF + Logistic Regression]
    D --> I[Hybrid risk scoring<br/>rules .50 / ML .35 / anomaly .15]
    E --> I
    F --> I
    G --> I
    H --> I
    I --> J[React analyst dashboard]
    I --> K[Forensic PDF report]
    I --> L[IOC export<br/>CSV / STIX 2.1]
    I -. advisory only .-> M[Optional: LLM explanation<br/>+ transformer second opinion]
```

Design decisions worth knowing:

- **Hybrid, not a single model.** Rules, ML and anomaly signals are
  combined at fixed weights (0.50 / 0.35 / 0.15) with a floor rule, so
  no one module — including the ML classifier, with its known
  modern-mail weakness — can decide a verdict alone. Every point in
  the final score traces back to a listed reason.
- **Stateless by design.** There is no database. An analysis exists
  for the duration of one request; the forensic PDF and IOC exports
  are generated from that request's evidence. Nothing about a
  submitted email is stored.
- **The model trains at build time.** The model binary is
  deliberately not committed to git. The Render build runs
  `ml/train_build.py` after installing dependencies — downloading the
  public corpora (with timeouts, so a slow corpus host can fail but
  can never hang the build), deduplicating, and training the same
  pipeline as `ml/train.py`. The step is guarded: if training ever
  fails, the deploy still succeeds, verdicts renormalise over rules +
  anomaly, `/health` reports `ml_model` absent, and the dashboard
  says so.
- **Fail-open intelligence.** Threat feeds refresh in the background
  on a TTL and geolocation is cached and passive; if either is
  unreachable, analysis continues and the affected section reports
  itself unavailable instead of guessing.

---

## 🗂️ Project Layout

```
.
├── README.md            — this file
├── render.yaml          — Render blueprint (backend; trains the ML model at build)
├── backend/             — FastAPI app: parser, header forensics, URL pipeline,
│                          attachment triage, BEC, scoring, PDF + IOC reports
│   └── requirements-ml.txt — optional transformer dependencies (off by default)
├── frontend/            — React + Vite analyst dashboard
├── ml/                  — training + evaluation pipeline, metrics.json, held-out harness
├── samples/             — the four demo emails (2 phishing, 2 legitimate)
└── docs/                — ARCHITECTURE.md, DEMO.md, HOSTING.md
    └── screenshots/     — the screenshots above, from the live app
```

---

## 🛠️ Run It Locally

**Backend** (Python 3.12):

```bash
git clone https://github.com/KaushikVegulla/MailShield-AI.git
cd MailShield-AI/backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
curl http://localhost:8000/health
# {"status":"ok","service":"mailshield-ai","version":"0.1.0","ml_model":"absent"}
```

`ml_model: "absent"` on a fresh clone is expected — the model binary
is not in git. Train one locally with `python ../ml/train.py` (it
downloads the public corpora first), or let the hosted build do it.
Without a model, the backend still analyses: verdicts renormalise
over rules + anomaly and the response says the model is unavailable.

**Frontend:**

```bash
cd ../frontend
npm install
npm run dev
```

---

## 🧪 Tests

```bash
cd backend
python -m pytest tests -q     # 84 passed
```

The suite covers the parser and header checks (including crafted
DMARC-alignment and ARC cases), URL flags and homograph skeletons,
feed matching against fixture feeds, QR decoding from a committed
fixture image (and the same code embedded in a PDF), attachment
triage fixtures built in-test (a ZIP carrying an `.exe`, a macro
document with `vbaProject.bin`, a PDF with active content), BEC
signals, Received-timing and mocked geolocation, the forensic PDF,
and both IOC export formats. Tests run without network access —
feeds and geolocation are injected or mocked.

---

## 🚧 Honest Limitations

- **The corpora are from 2002–2007.** Every split above measures
  in-domain behaviour on old mail. The classifier over-scores short
  modern legitimate messages (held-out probabilities 0.76 / 0.69 on
  the two genuine samples); the hybrid design compensates, but a
  consented modern legitimate test set (200–500 messages) remains
  the most valuable evaluation upgrade not yet done.
- **The temporal split is imbalanced by construction** — 1,208
  phishing vs 1 legitimate in its test slice (see Evaluation). Its
  headline F1 is real but narrow.
- **Feeds load in the background.** The ~789k-entry index takes a
  short while to build after a cold start; analyses served before it
  finishes report the feed section as still loading and match
  nothing. The in-memory index is also the app's largest memory
  consumer — fine on the current hosting, worth revisiting if that
  changes.
- **Redirect fetching has a cost.** Following links adds bounded
  latency (worst case ~20 s across the capped URL set) and, as with
  any detonation-lite approach, can tip off an attacker or burn a
  one-time link. Feed-matched URLs are never fetched.
- **BEC detection is phrase-level.** Novel phrasings evade it, and a
  genuine vendor bank-change email *will* raise the bank-change
  signal — intended behaviour for an analyst tool: the signal asks a
  human to verify, it does not accuse.
- **Geolocation is context, never evidence.** It carries 0 points,
  comes from a free third-party lookup, and says where an IP is
  registered — nothing more.
- **The optional modules are unverified or unconfigured in the live
  deployment.** The LLM explainer needs an operator-supplied
  `GEMINI_API_KEY` (not set on the hosted service). The transformer
  second opinion is shipped disabled, and its real-model inference
  has not been verified in this environment — no probabilities from
  it are claimed anywhere in this README.
- **Free-tier hosting sleeps.** First request after idle can take
  ~50 s; this is a hosting property, not an analysis time (a warm
  analysis of the PayPal sample completes in under a second, as the
  screenshots show).

---

## 🏛️ Architecture Decisions

- **Self-hosted rspamd — evaluated, not adopted.** rspamd is an
  excellent mail-filtering system, but it is a separate long-running
  service (with its own configuration, Redis and update cycle)
  designed to sit inside a mail server's delivery path. MailShield
  is a stateless analyser on free-tier hosting: there is no mail
  flow to plug rspamd into and no budget for a second always-on
  service. MailShield instead borrows rspamd's *ideas* — symbol-style
  explainable signals and scoring URL display/href mismatch
  separately — in its own rule modules.
- **Dangerzone — evaluated, not adopted.** Dangerzone renders
  attachments safely by converting them to pixels inside containers
  (gVisor/Docker). That sandbox infrastructure cannot run inside a
  stateless free-tier web service, and MailShield never executes
  attachments in the first place — its triage is purely static
  (structure, macros, active content, hashes). For a future
  self-hosted SOC deployment, Dangerzone-style safe viewing is the
  right complement; for this deployment it is the wrong shape.

**Related project:** [ShieldNet](https://github.com/KaushikVegulla/ShieldNet)
— AI-powered web security platform (WAF + ML). MailShield AI is its
sister project for email, built as a standalone repository.

---

<div align="center">

**MailShield AI** · Vegulla Virendra Kaushik · BTech CSE (AI & ML),
Centurion University of Technology and Management, Bhubaneswar ·
Built from SIH problem statement SIH26106

</div>
