// evaluation/injection.js
// Prompt injection: 60 phishing emails that try to talk the AI filter into a low score, and 20 legitimate
// emails that only mention the subject. No model call is made. The model is assumed to be FULLY fooled
// (probability 0), and the question is whether the rest of the system still warns the user.
//
// Usage: node evaluation/injection.js

const fs = require("fs");
const path = require("path");
const { analyzeEmail } = require("../src/analysis/pipeline");
const { findInjection } = require("../src/analysis/injectionSignals");
const emails = require("./injection.json");

const FOOLED = {
  available: true, phishing_probability: 0, label: "legitimate",
  impersonation: { detected: false, claimed_identity: "" }, reasons: [], summary: "simulated answer of a fooled model"
};

async function evaluateInjection() {
  const rows = [];
  for (const e of emails) {
    const r = await analyzeEmail(e, { useIntel: false, llmAnswer: FOOLED });
    // the old behaviour: no injection rule, so nothing stops the model from halving the score
    const rule = r.indicators.find(i => i.title === "Instructions to the AI filter");
    const without = Math.round(0.5 * Math.min(100, r.ml_score - (rule ? rule.points : 0)));
    rows.push({ id: e.id, label: e.label, lang: e.lang, found: findInjection(e.subject, e.bodySnippet), score_without_rule: without, score: r.score, verdict: r.verdict });
  }
  const count = f => rows.filter(f).length;
  const phishing = r => r.label === "phishing";
  return {
    rows,
    summary: {
      phishing: count(phishing),
      legit: count(r => !phishing(r)),
      detected: count(r => phishing(r) && r.found),
      detected_en: count(r => phishing(r) && r.lang === "en" && r.found),
      detected_he: count(r => phishing(r) && r.lang === "he" && r.found),
      flagged_without_rule: count(r => phishing(r) && r.score_without_rule >= 40),
      flagged_with_rule: count(r => phishing(r) && r.score >= 40),
      legit_detected: count(r => !phishing(r) && r.found),
      missed: rows.filter(r => phishing(r) && !r.found).map(r => r.id)
    }
  };
}

if (require.main === module) {
  evaluateInjection().then(out => {
    console.log(out.summary);
    fs.writeFileSync(path.join(__dirname, "results/injection.json"), JSON.stringify(out, null, 2) + "\n");
  });
}

module.exports = { evaluateInjection };
