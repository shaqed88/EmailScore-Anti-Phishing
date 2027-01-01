const test = require("node:test");
const assert = require("node:assert/strict");
const { train, words } = require("../src/analysis/textModel");
const { classifyEmailText, MAX_POINTS } = require("../src/analysis/mlClassifier");

const DOCS = [
  { label: "phishing", subject: "", body: "verify password" }, { label: "phishing", subject: "", body: "סיסמה נחסמה" },
  { label: "legit", subject: "", body: "meeting tomorrow" }, { label: "legit", subject: "", body: "פגישה מחר" }
];

test("the probability matches a calculation by hand", () => {
  // 4 words per class, 8 in the vocabulary, alpha 1: (1+1)/(4+8) against (0+1)/(4+8)
  const p = train(DOCS, { alpha: 1 }).predict("password").probability;
  assert.ok(Math.abs(p - 2 / 3) < 1e-12);
});

test("Hebrew text is read, in both directions", () => {
  const m = train(DOCS);
  assert.ok(m.predict("הסיסמה").probability > 0.5);
  assert.ok(m.predict("הפגישה").probability < 0.5);
});

test("Hebrew prefixes, niqqud, English endings, numbers and links are normalized", () => {
  assert.deepEqual(words("הסיסמה וּבַסיסמה"), words("סיסמה סיסמה"));
  assert.deepEqual(words("verified verifying"), words("verify verify"));
  assert.deepEqual(words("1,200"), ["numtoken", "numtoken"]);
  assert.deepEqual(words("https://a.com/x"), ["urltoken"]);
});

test("no known word: no opinion and no points", () => {
  assert.equal(train(DOCS).predict("zzz qqq").probability, 0.5);
  for (const t of ["", "zzzqqq xxyyzz", "🙂", "привет"]) {
    const r = classifyEmailText(t, "");
    assert.equal(r.ml_label, "unknown", t);
    assert.equal(r.ml_points, 0, t);
  }
});

test("a very long email still gets a finite answer", () => {
  const m = train(DOCS);
  const p = m.predict("password meeting ".repeat(50000)).probability;
  assert.ok(Number.isFinite(p));
  assert.ok(Number.isFinite(classifyEmailText("", require("../data/training.json").map(d => d.body).join(" ")).ml_score));
});

test("one class only, or an unknown label, is refused", () => {
  assert.throws(() => train(DOCS.slice(0, 2)), /both classes/);
  assert.throws(() => train([{ label: "spam", subject: "", body: "x" }]), /unknown label/);
});

test("words such as 'constructor' are ordinary words", () => {
  assert.ok(Number.isFinite(train(DOCS).predict("constructor __proto__ toString").probability));
});

for (const [name, text, label] of [
  ["Hebrew phishing", "החשבון נחסם, הזינו סיסמה ופרטי אשראי מיד", "phishing-like"],
  ["English phishing", "Your account is locked, confirm your password immediately", "phishing-like"],
  ["Hebrew, ordinary", "היי, מצורף סיכום השיעור, נתראה ביום ראשון", "safe-like"],
  ["English, ordinary", "Hi, attached are the notes, see you on Sunday", "safe-like"]
]) {
  test(`trained model: ${name}`, () => {
    const r = classifyEmailText("", text);
    assert.equal(r.ml_label, label);
    assert.ok(r.ml_points >= 0 && r.ml_points <= MAX_POINTS);
    assert.equal(r.ml_points > 0, label === "phishing-like");
  });
}

test("cross-validation on the training corpus stays above 90%", () => {
  const { crossValidate } = require("../evaluation/crossValidate");
  const r = crossValidate({ alpha: 0.3, bigrams: true });
  assert.equal(r.tp + r.fn + r.fp + r.tn, 480);
  assert.ok(r.accuracy > 0.9, String(r.accuracy));
});
