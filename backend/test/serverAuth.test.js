const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

// Keep the real scan history and the network out of the tests
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "emailscore-"));
process.env.SCAN_HISTORY_FILE = path.join(dir, "history.json");
delete process.env.ANTHROPIC_API_KEY;
delete process.env.OPENROUTER_API_KEY;
delete process.env.LLM_PROVIDER;

const { createApp } = require("../src/app");
const TOKEN = "t".repeat(40);
let server, base;

test.before(async () => {
  server = createApp({ apiToken: TOKEN }).listen(0, "127.0.0.1");
  await new Promise(r => server.once("listening", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => {
  server.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const ROUTES = [["POST", "/scan"], ["GET", "/history"], ["GET", "/settings/blacklist"], ["POST", "/settings/blacklist"], ["DELETE", "/settings/blacklist/a@b.com"]];
const call = (method, url, authorization) => fetch(base + url, {
  method,
  headers: { "content-type": "application/json", ...(authorization ? { authorization } : {}) },
  body: method === "POST" ? JSON.stringify({ subject: "hi", from: "a@b.com", email: "x@y.com" }) : undefined
});

test("no token: 401 on every route", async () => {
  for (const [m, u] of ROUTES) assert.equal((await call(m, u)).status, 401, `${m} ${u}`);
});

test("another scheme or an empty token: 401", async () => {
  for (const a of ["Basic abc", "Bearer ", TOKEN]) assert.equal((await call("GET", "/history", a)).status, 401, a);
});

test("wrong token: 403 on every route", async () => {
  for (const [m, u] of ROUTES) assert.equal((await call(m, u, "Bearer wrong")).status, 403, `${m} ${u}`);
});

test("a rejected request changes nothing", async () => {
  await call("POST", "/settings/blacklist");
  await call("POST", "/settings/blacklist", "Bearer wrong");
  assert.deepEqual(await (await call("GET", "/settings/blacklist", `Bearer ${TOKEN}`)).json(), []);
});

test("correct token: 200, and /scan returns a result", async () => {
  for (const [m, u] of ROUTES) assert.equal((await call(m, u, `Bearer ${TOKEN}`)).status, 200, `${m} ${u}`);
  const r = await (await call("POST", "/scan", `Bearer ${TOKEN}`)).json();
  assert.equal(typeof r.score, "number");
  assert.equal(r.email_auth.status, "missing");
});

test("the health check is open", async () => {
  assert.equal((await call("GET", "/")).status, 200);
});

test("the server does not start without a long enough API_TOKEN", () => {
  for (const API_TOKEN of ["", "short"]) {
    const r = spawnSync(process.execPath, [path.join(__dirname, "../server.js")], {
      cwd: dir, env: { ...process.env, API_TOKEN, PORT: "0" }, encoding: "utf-8", timeout: 15000
    });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /API_TOKEN/);
  }
});

test("bad JSON and an oversized body are refused, and the server keeps running", async () => {
  const send = body => fetch(base + "/scan", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` }, body });
  assert.equal((await send("{broken")).status, 400);
  assert.equal((await send(JSON.stringify({ bodySnippet: "x".repeat(20 * 1024 * 1024) }))).status, 413);
  assert.equal((await call("GET", "/")).status, 200);
});

test("the message body is not kept in the history", async () => {
  await fetch(base + "/scan", {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify({ subject: "s", from: "a@b.com", bodySnippet: "PRIVATE-TEXT" })
  });
  const history = await (await call("GET", "/history", `Bearer ${TOKEN}`)).text();
  assert.match(history, /a@b\.com/);
  assert.equal(history.includes("PRIVATE-TEXT"), false);
});
