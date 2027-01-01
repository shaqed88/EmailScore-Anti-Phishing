// evaluation/crossValidate.js
// 10-fold cross-validation of the Naive Bayes model, on data/training.json only.
// Every message is classified by a model that did not see it. The evaluation emails are never read here.
//
// Usage: node evaluation/crossValidate.js

const fs = require("fs");
const path = require("path");
const { train } = require("../src/analysis/textModel");

const FOLDS = 10;
const docs = JSON.parse(fs.readFileSync(path.join(__dirname, "../data/training.json"), "utf-8"));

// The corpus is grouped by label and language, so taking every 10th message keeps the folds balanced
function crossValidate(options) {
  const r = { tp: 0, fn: 0, fp: 0, tn: 0, wrong: { en: 0, he: 0 } };
  for (let k = 0; k < FOLDS; k++) {
    const model = train(docs.filter((_, i) => i % FOLDS !== k), options);
    docs.forEach((d, i) => {
      if (i % FOLDS !== k) return;
      const flagged = model.predict(`${d.subject} ${d.body}`).probability > 0.5;
      const phishing = d.label === "phishing";
      r[phishing ? (flagged ? "tp" : "fn") : (flagged ? "fp" : "tn")]++;
      if (flagged !== phishing) r.wrong[d.lang]++;
    });
  }
  r.accuracy = (r.tp + r.tn) / docs.length;
  return r;
}

if (require.main === module) {
  const rows = [];
  for (const bigrams of [false, true]) {
    for (const alpha of [0.1, 0.3, 1]) rows.push({ alpha, bigrams, ...crossValidate({ alpha, bigrams }) });
  }
  for (const r of rows) console.log(JSON.stringify(r));
  const out = path.join(__dirname, "results/cross_validation.json");
  fs.writeFileSync(out, JSON.stringify({ folds: FOLDS, messages: docs.length, rows }, null, 2) + "\n");
}

module.exports = { crossValidate };
