// The numbers in the report come from these functions
const test = require("node:test");
const assert = require("node:assert/strict");
const { metrics, wilson, mapLimit, csvCell } = require("../evaluation/evaluate");

const row = (label, verdict, latency_ms = 1) => ({ label, verdict, latency_ms });

test("metrics on a small example calculated by hand", () => {
  const m = metrics([row("phishing", "MALICIOUS"), row("phishing", "SUSPICIOUS"), row("phishing", "SAFE"), row("legit", "SAFE"), row("legit", "SUSPICIOUS")]);
  assert.deepEqual([m.tp, m.fn, m.fp, m.tn], [2, 1, 1, 1]);
  assert.equal(m.detection_rate, 2 / 3);
  assert.equal(m.precision, 2 / 3);
  assert.equal(m.accuracy, 3 / 5);
  assert.equal(m.f1, 2 / 3);
  assert.equal(m.false_positive_rate, 1 / 2);
});

test("Wilson interval matches published values", () => {
  const near = (a, b) => assert.ok(Math.abs(a - b) < 0.001, `${a} ${b}`);
  near(wilson(20, 20)[0], 0.839); near(wilson(20, 20)[1], 1);
  near(wilson(0, 10)[0], 0); near(wilson(0, 10)[1], 0.278);
});

test("mapLimit keeps the order and never exceeds the limit", async () => {
  let active = 0, most = 0;
  const out = await mapLimit([5, 1, 3, 2], 2, async x => {
    most = Math.max(most, ++active);
    await new Promise(r => setTimeout(r, x));
    active--;
    return x * 10;
  });
  assert.deepEqual(out, [50, 10, 30, 20]);
  assert.equal(most, 2);
});

test("CSV cells with commas and quotes are escaped", () => {
  assert.equal(csvCell('a,"b"'), '"a,""b"""');
  assert.equal(csvCell(undefined), "");
});
