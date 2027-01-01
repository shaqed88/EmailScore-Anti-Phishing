// evaluation/evaluate.js
// Runs the labeled test set through three configurations of the pipeline and computes metrics:
//   rules         - rule-based engine only
//   rules+nb      - rules + Naive Bayes boost
//   rules+nb+llm  - full system with Claude (needs ANTHROPIC_API_KEY)
//
// Usage (from the backend folder):
//   node evaluation/evaluate.js            # all configurations that can run
//   node evaluation/evaluate.js --holdout  # the second set (holdout.json)
//   node evaluation/evaluate.js --large large.json  # 200 messages, 120 of them real mail (see build_large.py)
//   node evaluation/evaluate.js --saved-llm  # no model calls: reuse the answers saved in results/run-2026-12-27
//   node evaluation/evaluate.js --intel    # also query VirusTotal (slow: free API = 4 requests/min)
//
// Output: evaluation/results/summary.md, summary.json and per_email_<config>.csv
// A message counts as "flagged" when the verdict is SUSPICIOUS or MALICIOUS.

try { require("dotenv").config(); } catch { /* dotenv not installed: use real env vars */ }
const fs = require("fs");
const path = require("path");
const { analyzeEmail } = require("../src/analysis/pipeline");

const useHoldout = process.argv.includes("--holdout");
const largeFile = process.argv.includes("--large") ? process.argv[process.argv.indexOf("--large") + 1] : null;
const DATA_FILE = largeFile ? path.resolve(largeFile) : path.join(__dirname, useHoldout ? "holdout.json" : "emails.json");
const OUT_DIR = path.join(__dirname, "results", largeFile ? "large" : useHoldout ? "holdout" : "");
const useIntel = process.argv.includes("--intel");
const useSavedLLM = process.argv.includes("--saved-llm");
const SAVED_DIR = path.join(__dirname, "results/run-2026-12-27", useHoldout ? "holdout" : "");
const PARALLEL_LLM_CALLS = 4;

/** 95% Wilson interval for k successes out of n: small sets give wide intervals */
function wilson(k, n, z = 1.96) {
  if (!n) return [NaN, NaN];
  const p = k / n, d = 1 + (z * z) / n;
  const mid = (p + (z * z) / (2 * n)) / d;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, mid - half), Math.min(1, mid + half)];
}

/** Saved model answers. They depend only on the email and the prompt, not on the rules or Naive Bayes. */
function savedAnswers(file) {
  const rows = [];
  let row = [""], quoted = false;
  for (const c of fs.readFileSync(file, "utf-8").replace(/^\uFEFF/, "") + "\n") {
    if (c === '"') { if (!quoted && row.q) row[row.length - 1] += '"'; quoted = !quoted; row.q = !quoted; continue; }
    row.q = false;
    if (c === "," && !quoted) row.push("");
    else if (c === "\n" && !quoted) { rows.push(row); row = [""]; }
    else row[row.length - 1] += c;
  }
  const header = rows.shift();
  const answers = {};
  for (const r of rows.filter(x => x.length === header.length)) {
    const o = Object.fromEntries(header.map((h, i) => [h, r[i]]));
    if (o.llm_probability === "") throw new Error(`no saved model answer for ${o.id}`);
    const p = Number(o.llm_probability);
    answers[o.id] = {
      available: true, phishing_probability: p, label: (/AI analysis: (\w+)/.exec(o.top_indicators) || [])[1] || "saved",
      impersonation: { detected: o.impersonation !== "no", claimed_identity: o.impersonation === "no" ? "" : o.impersonation },
      reasons: [], summary: o.llm_summary, saved_latency_ms: Number(o.latency_ms)
    };
  }
  return answers;
}

/** Runs fn on every item, a few at a time, and keeps the order of the results */
async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

function hasModule(name) {
  try { require.resolve(name); return true; } catch { return false; }
}

const CONFIGS = [
  { name: "rules", useML: false, useLLM: false },
  { name: "rules+nb", useML: true, useLLM: false, needs: () => hasModule("natural") || "package 'natural' is not installed (run npm install)" },
  { name: "rules+nb+llm", useML: true, useLLM: true, needs: () => (hasModule("natural") && !!(useSavedLLM || process.env.ANTHROPIC_API_KEY || process.env.OPENROUTER_API_KEY)) || "needs npm install and ANTHROPIC_API_KEY or OPENROUTER_API_KEY in .env" }
];

function pct(x) { return Number.isFinite(x) ? (x * 100).toFixed(1) + "%" : "-"; }

function metrics(rows) {
  let tp = 0, fn = 0, fp = 0, tn = 0;
  for (const r of rows) {
    const flagged = r.verdict !== "SAFE";
    if (r.label === "phishing") flagged ? tp++ : fn++;
    else flagged ? fp++ : tn++;
  }
  const precision = tp / (tp + fp);
  const recall = tp / (tp + fn);
  const lat = rows.map(r => r.latency_ms).sort((a, b) => a - b);
  return {
    tp, fn, fp, tn,
    detection_rate: recall,
    detection_ci95: wilson(tp, tp + fn),
    false_positive_ci95: wilson(fp, fp + tn),
    false_positive_rate: fp / (fp + tn),
    precision,
    accuracy: (tp + tn) / rows.length,
    f1: (2 * precision * recall) / (precision + recall),
    avg_latency_ms: Math.round(lat.reduce((a, b) => a + b, 0) / lat.length),
    p95_latency_ms: lat[Math.min(lat.length - 1, Math.ceil(lat.length * 0.95) - 1)]
  };
}

function csvCell(v) {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

async function run() {
  const emails = JSON.parse(fs.readFileSync(DATA_FILE, "utf-8"));
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const saved = useSavedLLM ? savedAnswers(path.join(SAVED_DIR, "per_email_rules_nb_llm.csv")) : null;
  const summary = { date: new Date().toISOString(), n: emails.length, intel: useIntel, model_answers: saved ? "saved, 2026-12-27" : "new", configs: {} };

  for (const cfg of CONFIGS) {
    const ok = cfg.needs ? cfg.needs() : true;
    if (ok !== true) {
      console.log(`- skipping ${cfg.name}: ${ok}`);
      summary.configs[cfg.name] = { skipped: ok };
      continue;
    }

    console.log(`- running ${cfg.name} on ${emails.length} emails...`);
    // load and train before the clock starts
    if (cfg.useML) require("../src/analysis/mlClassifier").classifyEmailText("warm up", "");
    const rows = await mapLimit(emails, cfg.useLLM ? PARALLEL_LLM_CALLS : 1, async e => {
      // history = [] so that the repeat-sender rule does not leak between test emails
      const r = await analyzeEmail(e, { history: [], useIntel, useML: cfg.useML, useLLM: cfg.useLLM, llmAnswer: saved && saved[e.id] });
      return {
        id: e.id,
        label: e.label,
        category: e.category,
        rule_score: r.rule_score,
        nb_probability: r.ml ? r.ml.ml_score : "",
        ml_score: r.ml_score,
        llm_probability: r.llm && r.llm.available ? r.llm.phishing_probability : "",
        impersonation: r.llm && r.llm.available ? (r.llm.impersonation.detected ? r.llm.impersonation.claimed_identity || "yes" : "no") : "",
        score: r.score,
        verdict: r.verdict,
        correct: (r.verdict !== "SAFE") === (e.label === "phishing"),
        latency_ms: saved && cfg.useLLM ? saved[e.id].saved_latency_ms : r.latency_ms,
        top_indicators: (r.top_indicators || []).slice(0, 3).map(i => `${i.title} (${i.points})`).join("; "),
        // real mail belongs to its senders, so what the model wrote about it is not saved
        llm_summary: r.llm && r.llm.available && e.category !== "real" ? r.llm.summary : ""
      };
    });

    const m = metrics(rows);
    summary.configs[cfg.name] = { metrics: m, errors: rows.filter(r => !r.correct).map(r => r.id) };
    if (cfg.useLLM) summary.configs[cfg.name].no_model_answer = rows.filter(r => r.llm_probability === "").map(r => r.id);
    if (largeFile) {
      summary.configs[cfg.name].real = metrics(rows.filter(r => r.category === "real"));
      summary.configs[cfg.name].written = metrics(rows.filter(r => r.category !== "real"));
    }

    const header = Object.keys(rows[0]);
    const csv = [header.join(",")].concat(rows.map(r => header.map(h => csvCell(r[h])).join(","))).join("\n");
    fs.writeFileSync(path.join(OUT_DIR, `per_email_${cfg.name.replace(/\+/g, "_")}.csv`), "﻿" + csv);
  }

  // Markdown summary
  const names = Object.keys(summary.configs).filter(n => summary.configs[n].metrics);
  const line = (label, f) => `| ${label} | ` + names.map(n => f(summary.configs[n].metrics, summary.configs[n])).join(" | ") + " |";
  const md = [
    `# Evaluation results`,
    ``,
    `Date: ${summary.date}  `,
    `Test set: ${summary.n} labeled emails (${emails.filter(e => e.label === "phishing").length} phishing, ${emails.filter(e => e.label !== "phishing").length} legitimate)  `,
    `VirusTotal: ${useIntel ? "on" : "off"}  `,
    `Model answers: ${summary.model_answers}  `,
    `Flagged = verdict SUSPICIOUS or MALICIOUS`,
    ``,
    `| Metric | ` + names.join(" | ") + " |",
    `|---|` + names.map(() => "---").join("|") + "|",
    line("Detection rate (recall)", m => pct(m.detection_rate)),
    line("Detection rate, 95% CI", m => m.detection_ci95.map(pct).join(" - ")),
    line("Missed phishing (FN)", m => m.fn),
    line("False alarms (FP)", m => m.fp),
    line("False positive rate", m => pct(m.false_positive_rate)),
    line("False positive rate, 95% CI", m => m.false_positive_ci95.map(pct).join(" - ")),
    line("Precision", m => pct(m.precision)),
    line("Accuracy", m => pct(m.accuracy)),
    line("F1", m => m.f1.toFixed(3)),
    line("Avg latency (ms)", m => m.avg_latency_ms),
    line("p95 latency (ms)", m => m.p95_latency_ms),
    ...(largeFile ? ["real", "written"].flatMap(k => [
      line(`Detected, ${k} messages`, (m, c) => `${c[k].tp}/${c[k].tp + c[k].fn}`),
      line(`False alarms, ${k} messages`, (m, c) => `${c[k].fp}/${c[k].fp + c[k].tn}`)
    ]) : []),
    ``,
    `## Misclassified emails`,
    ``
  ];
  for (const n of Object.keys(summary.configs)) {
    const c = summary.configs[n];
    md.push(c.skipped ? `- **${n}**: skipped (${c.skipped})` : `- **${n}**: ${c.errors.length ? c.errors.join(", ") : "none"}`);
  }

  fs.writeFileSync(path.join(OUT_DIR, "summary.json"), JSON.stringify(summary, null, 2));
  fs.writeFileSync(path.join(OUT_DIR, "summary.md"), md.join("\n") + "\n");
  console.log("\n" + md.join("\n"));
}

if (require.main === module) {
  run().catch(err => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { metrics, wilson, mapLimit, csvCell, savedAnswers };
