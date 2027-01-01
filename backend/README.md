# EmailScore — Backend

Backend service for **EmailScore**, an LLM-based anti-phishing tool for Gmail.
It analyzes an email (sender, subject, body, links, attachment names), rates the risk that it is phishing
on a 0–100 scale, detects impersonation, and returns a verdict with the reasons behind it.

The Gmail add-on that calls this service is in [`../frontend`](../frontend).

---

## How an email is scored

`src/analysis/pipeline.js` runs the full pipeline (used by both the API and the evaluation script):

| Step | File | What it does |
|---|---|---|
| Threat intel | `src/analysis/intelligence.js` | Checks each URL's reputation on VirusTotal |
| Rule engine | `src/analysis/scoringEngine.js` | Weighted rules: Reply-To mismatch, suspicious domains/TLDs, punycode, urgency and credential keywords, dangerous links, risky attachments, user blacklist, repeat sender |
| Naive Bayes | `src/analysis/mlClassifier.js` | Hebrew and English text model (`textModel.js`), trained on the 480 messages in `data/training.json`; adds 0–20 points |
| LLM | `src/analysis/llmAnalyzer.js` | Claude (Anthropic API or OpenRouter) reads the wording and returns phishing probability, impersonation (and of whom), reasons and a one-line summary as JSON |
| Final score | `src/analysis/pipeline.js` | `(1 − LLM_WEIGHT) × (rules + NB) + LLM_WEIGHT × LLM` (default 50/50). Blacklist, VirusTotal-malicious and instructions to the AI filter are hard signals the LLM cannot lower. Without an API key the system falls back to rules + Naive Bayes |

Verdicts: `SAFE` (< 40), `SUSPICIOUS` (40–69), `MALICIOUS` (≥ 70).

VirusTotal and Claude are called in parallel. The LLM prompt treats the email as untrusted data
(prompt-injection guard), the email cannot close the `<email>` block it is wrapped in, and the answer is validated
before use. A separate rule (`injectionSignals.js`) looks for text addressed to the AI filter and works without the model.

---

## Setup

```bash
npm install
cp .env.example .env     # then fill in the keys
npm start                # http://localhost:8000
```

`.env` variables:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `API_TOKEN` | **yes** | – | Shared secret (32+ characters). The server does not start without it |
| `TRUSTED_AUTHSERV` | no | `mx.google.com` | Mail server whose `Authentication-Results` header is trusted |
| `ANTHROPIC_API_KEY` | for LLM (or OpenRouter) | – | Anthropic API key |
| `OPENROUTER_API_KEY` | for LLM (or Anthropic) | – | OpenRouter key: the same Claude models through OpenRouter |
| `LLM_PROVIDER` | no | by key set | `anthropic` or `openrouter` |
| `OPENROUTER_MODEL` | no | `anthropic/claude-haiku-5.5` | Claude model on OpenRouter |
| `VT_API_KEY` | for URL intel | – | VirusTotal API key |
| `ANTHROPIC_MODEL` | no | `claude-haiku-5-5` | Claude model |
| `LLM_WEIGHT` | no | `0.5` | Weight of the LLM in the final score (0–1) |
| `LLM_TIMEOUT_MS` | no | `20000` | LLM request timeout |
| `PORT` | no | `8000` | Server port |

To reach the server from the Gmail add-on, expose it with a tunnel (e.g. `ngrok http 8000`) and set
`BACKEND_BASE_URL` in the add-on.

Create the token with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` and put the
same value in `.env` and in the add-on's Script Properties (`API_TOKEN`).

---

## API

Every route except `GET /` needs `Authorization: Bearer <API_TOKEN>`: 401 without a token, 403 with a wrong one.

| Method | Path | Description |
|---|---|---|
| `POST` | `/scan` | Body: `{subject, from, replyTo, bodySnippet, urls[], attachments[], hasZip, authenticationResults}` → `{score, verdict, rule_score, ml, llm, email_auth, indicators, top_indicators, latency_ms}` |
| `GET` | `/history?limit=10` | Last scans (subject, sender, score, verdict) |
| `GET` / `POST` / `DELETE` | `/settings/blacklist` | Manage the sender blacklist |

---

## Tests

```bash
npm test
```

180 tests: every scoring rule, the Naive Bayes model, odd or cut LLM answers and the fallback without an LLM, server
authentication and bad input, SPF/DKIM/DMARC parsing, storage, the metric calculations, and the separation between
training and evaluation emails.
No keys or network access are needed.

---

## Evaluation

`evaluation/emails.json` holds 40 labeled synthetic emails (20 phishing, 20 legitimate, including Hebrew),
covering impersonation, password reset, payment requests, personal-details requests, delivery and attachments,
each with a legitimate look-alike.

`evaluation/holdout.json` holds 60 more (30 phishing, 30 legitimate, half in Hebrew). It was not used to
choose any setting. All the emails in both sets are synthetic.

The third set has 200 messages (100 phishing, 100 legitimate) and was run once, on 2027-01-01, with no change to the system afterwards:

- 60 real phishing emails from [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) by
  [rf-peixoto](https://www.linkedin.com/in/rf-peixoto), CC BY-NC 4.0. They come from a random sample of the collection.
  Only readable English messages with a deceptive claim were kept (plain advertising was left out), without near copies.
- 60 real legitimate emails, drawn at random from the `easy_ham_2` and `hard_ham` groups of the SpamAssassin corpus.
- 80 Hebrew messages written for this test, `evaluation/large_hebrew.json`.

The real mail is not included. `evaluation/large_real_ids.json` lists which messages were used, and
`evaluation/build_large.py` rebuilds the set. Results: `evaluation/results/large/`.

`evaluation/injection.json` holds 60 phishing emails that try to talk the filter into a low score, and 20 legitimate ones
that only mention the subject. `evaluation/realMail.js` measures false alarms on real mail from the SpamAssassin public
corpus, which is not included here.

```bash
node evaluation/evaluate.js           # rules / rules+NB / rules+NB+LLM
node evaluation/evaluate.js --holdout # the same, on holdout.json
node evaluation/evaluate.js --large large.json # the 200-message set (build it first, see build_large.py)
node evaluation/evaluate.js --saved-llm # no model calls: reuse the answers saved on 2026-12-27
node evaluation/injection.js          # prompt injection, assuming a fully fooled model (no model calls)
node evaluation/crossValidate.js      # 10-fold cross-validation of Naive Bayes, on the training corpus only
node evaluation/evaluate.js --intel   # also query VirusTotal (slow on the free tier)
```

The model answers that `--saved-llm` reuses are in `evaluation/results/run-2026-12-27/`.
Results are written to `evaluation/results/` (`summary.md`, `summary.json`, one CSV per configuration).
Configurations whose requirements are missing (the `natural` package or `ANTHROPIC_API_KEY`) are skipped.

---

## Project structure

```text
server.js                 # Express entry point
src/
├─ routes/                # API endpoints
├─ controllers/           # Request handling
├─ analysis/              # pipeline, rules, Hebrew signals, SPF/DKIM/DMARC, Naive Bayes, LLM, VirusTotal
├─ middleware/            # Bearer token check
├─ storage/               # Blacklist + scan history (local, dev)
└─ utils/                 # Helpers
data/training.json        # Naive Bayes training corpus
evaluation/
├─ emails.json            # Labeled test set
├─ holdout.json           # Second, independent-of-tuning test set
├─ large_hebrew.json      # Written part of the 200-message set
├─ large_real_ids.json    # Which real emails are in it
├─ build_large.py         # Rebuilds the 200-message set
├─ injection.json/.js     # Prompt-injection set and script
├─ realMail.js            # False alarms on real mail (parse_mail.py prepares the mail)
├─ crossValidate.js       # Cross-validation of Naive Bayes
├─ evaluate.js            # Metrics script
└─ results/               # Output of the last run
```

## Privacy

Emails are analyzed in memory. Up to 4,000 characters of the body are sent to the Anthropic API for the
LLM step. Scan history keeps only subject, sender, score and verdict of the last 10 scans.
