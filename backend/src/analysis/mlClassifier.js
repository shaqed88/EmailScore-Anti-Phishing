// src/analysis/mlClassifier.js
// Naive Bayes opinion on the email text, trained on data/training.json when first used.
// The corpus must stay separate from the evaluation emails (checked by test/corpus.test.js).

const { train } = require("./textModel");
const corpus = require("../../data/training.json");

// The most points a certain "phishing" answer adds: as much as one medium rule, never a verdict by itself
const MAX_POINTS = 20;

let model;

function classifyEmailText(subject = "", body = "") {
  // words and word pairs with alpha 0.3: the best setting in evaluation/crossValidate.js
  if (!model) model = train(corpus, { alpha: 0.3, bigrams: true });

  const { probability, known, top } = model.predict(`${subject} ${body}`);
  return {
    ml_model: "Naive Bayes",
    ml_label: known === 0 ? "unknown" : probability > 0.5 ? "phishing-like" : "safe-like",
    ml_score: Math.round(probability * 100),
    ml_points: Math.max(0, Math.round(MAX_POINTS * (2 * probability - 1))),
    ml_top_words: top
  };
}

module.exports = { classifyEmailText, MAX_POINTS };
