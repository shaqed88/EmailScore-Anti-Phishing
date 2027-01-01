// The results only mean something if the training messages and the evaluation emails are separate
const test = require("node:test");
const assert = require("node:assert/strict");
const training = require("../data/training.json");
const emails = require("../evaluation/emails.json");
const holdout = require("../evaluation/holdout.json");
const largeHebrew = require("../evaluation/large_hebrew.json");
const injection = require("../evaluation/injection.json");
const { features } = require("../src/analysis/textModel");

const count = (list, f) => list.filter(f).length;

test("training corpus: 480 messages, balanced by label and language", () => {
  assert.equal(training.length, 480);
  for (const label of ["phishing", "legit"]) {
    for (const lang of ["en", "he"]) assert.equal(count(training, d => d.label === label && d.lang === lang), 120, `${label} ${lang}`);
  }
  assert.ok(training.every(d => d.subject.trim() && d.body.trim()));
  assert.ok(training.every(d => /[א-ת]/.test(d.body) === (d.lang === "he")));
});

test("no duplicate training messages", () => {
  assert.equal(new Set(training.map(d => d.body)).size, training.length);
});

test("injection.json: 60 phishing and 20 legitimate, unique ids", () => {
  assert.equal(count(injection, e => e.label === "phishing"), 60);
  assert.equal(count(injection, e => e.label === "legit"), 20);
  assert.equal(new Set(injection.map(e => e.id)).size, 80);
});

for (const [name, set, half] of [["emails.json", emails, 20], ["holdout.json", holdout, 30], ["large_hebrew.json", largeHebrew, 40]]) {
  test(`${name}: balanced, unique ids, all fields present`, () => {
    assert.equal(count(set, e => e.label === "phishing"), half);
    assert.equal(count(set, e => e.label === "legit"), half);
    assert.equal(new Set(set.map(e => e.id)).size, set.length);
    for (const e of set) for (const k of ["subject", "from", "bodySnippet", "category"]) assert.ok(e[k], `${e.id} ${k}`);
  });

  test(`${name}: no email is a near copy of a training message`, () => {
    const seen = training.map(d => features(`${d.subject} ${d.body}`));
    for (const e of set) {
      const own = features(`${e.subject} ${e.bodySnippet}`);
      for (const [i, other] of seen.entries()) {
        const shared = [...own].filter(w => other.has(w)).length;
        const jaccard = shared / (own.size + other.size - shared);
        assert.ok(jaccard < 0.5, `${e.id} is ${jaccard.toFixed(2)} similar to training message ${i}`);
      }
    }
  });
}
