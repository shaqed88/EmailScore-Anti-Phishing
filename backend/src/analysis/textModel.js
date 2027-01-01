// src/analysis/textModel.js
// Multinomial Naive Bayes for Hebrew and English email text.
//
// Written here instead of using natural.BayesClassifier, whose tokenizer drops every Hebrew letter:
// each Hebrew email got the same 50/50 answer. Scores are kept as logarithms, so long emails are safe.

const { PorterStemmer } = require("natural");
const { normalizeHebrew } = require("./hebrewSignals");

const STOP = new Set((
  "a an the and or of to in on at is are was were be been it its this that these with for from as by we you your our i my me us " +
  "של את על עם זה זו זאת הוא היא הם הן אני אנחנו אתה אתם או גם כי אם לא יש אין כל"
).split(" "));

// ה, ב, ל, ו, כ, ש, מ in front of a word that stays at least 3 letters long
function hebrewStem(w) {
  return w.length > 4 ? w.replace(/^ו?[הבלכשמ]?(?=[א-ת]{3,})/, "") : w;
}

function words(text) {
  const t = normalizeHebrew(text).replace(/https?:\/\/\S+/g, " urltoken ").replace(/(?<=[א-ת])["'״׳](?=[א-ת])/g, "");
  return (t.match(/[a-z]+(?:'[a-z]+)?|[א-ת]+|\d+/g) || [])
    .filter(w => !STOP.has(w))
    .map(w => (/^\d/.test(w) ? "numtoken" : /[א-ת]/.test(w) ? hebrewStem(w) : PorterStemmer.stem(w)));
}

/** Words (and optionally pairs of neighbouring words), each counted once per email */
function features(text, bigrams = false) {
  const w = words(text);
  const pairs = bigrams ? w.slice(1).map((x, i) => `${w[i]} ${x}`) : [];
  return new Set([...w, ...pairs]);
}

/**
 * @param {{label: string, subject: string, body: string}[]} docs
 * @param {{alpha?: number, bigrams?: boolean}} options  alpha: Laplace smoothing
 */
function train(docs, { alpha = 0.1, bigrams = false } = {}) {
  const classes = { phishing: { n: 0, total: 0, counts: new Map() }, legit: { n: 0, total: 0, counts: new Map() } };
  const vocabulary = new Set();
  for (const d of docs) {
    const c = classes[d.label];
    if (!c) throw new Error(`unknown label: ${d.label}`);
    c.n++;
    for (const f of features(`${d.subject} ${d.body}`, bigrams)) {
      c.counts.set(f, (c.counts.get(f) || 0) + 1);
      c.total++;
      vocabulary.add(f);
    }
  }
  if (!classes.phishing.n || !classes.legit.n) throw new Error("both classes need training examples");

  const logP = (c, f) => Math.log(((c.counts.get(f) || 0) + alpha) / (c.total + alpha * vocabulary.size));
  const prior = Math.log(classes.phishing.n / classes.legit.n);

  function predict(text) {
    const known = [...features(text, bigrams)].filter(f => vocabulary.has(f));
    // nothing we have seen before: no opinion
    if (!known.length) return { probability: 0.5, known: 0, top: [] };
    const weights = known.map(f => [f, logP(classes.phishing, f) - logP(classes.legit, f)]);
    const logOdds = prior + weights.reduce((a, [, w]) => a + w, 0);
    return {
      probability: 1 / (1 + Math.exp(-logOdds)),
      known: known.length,
      top: weights.filter(([, w]) => w > 0).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([f]) => f)
    };
  }
  return { predict, vocabularySize: vocabulary.size, trainedOn: docs.length };
}

module.exports = { train, words, features };
