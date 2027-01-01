const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "emailscore-store-"));
const FILE = path.join(dir, "history.json");
process.env.SCAN_HISTORY_FILE = FILE;
const SH = require("../src/storage/scanHistoryStore");
const BL = require("../src/storage/blacklistStore");
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

test("history: empty when there is no file", () => assert.deepEqual(SH.getLast(), []));

test("history: keeps the last 10, newest first", () => {
  for (let i = 1; i <= 12; i++) SH.addScan({ subject: `s${i}` });
  assert.deepEqual(SH.getLast().map(h => h.subject), ["s12", "s11", "s10", "s9", "s8", "s7", "s6", "s5", "s4", "s3"]);
  assert.equal(SH.getLast(2).length, 2);
});

test("history: a damaged file is treated as empty, and the next scan repairs it", () => {
  fs.writeFileSync(FILE, "{not json");
  assert.deepEqual(SH.getLast(), []);
  SH.addScan({ subject: "after" });
  assert.equal(SH.getLast()[0].subject, "after");
});

test("blacklist: ignores case, spaces and empty values", () => {
  BL.add("  Bad@X.com ");
  assert.equal(BL.has("bad@x.com"), true);
  BL.remove("BAD@x.COM");
  assert.equal(BL.has("bad@x.com"), false);
  BL.add("   ");
  assert.deepEqual(BL.getAll(), []);
});
