const test = require("node:test");
const assert = require("node:assert/strict");
const T = require("../src/utils/text");
const U = require("../src/utils/url");
const M = require("../src/utils/misc");

const table = (name, fn, cases) => {
  for (const [input, expected] of cases) {
    test(`${name}(${JSON.stringify(input)})`, () => assert.deepEqual(fn(input), expected));
  }
};

table("extractEmail", T.extractEmail, [
  ["Dana <Dana@Example.com>", "dana@example.com"], ["a.b+c@mail.co.il", "a.b+c@mail.co.il"], ["no address", ""], [null, ""]
]);
table("domainOf", T.domainOf, [["a@mail.example.com", "mail.example.com"], ["", ""], ["none", ""]]);
table("extOf", T.extOf, [["a.PDF", "pdf"], ["a.tar.gz", "gz"], ["noext", ""], [undefined, ""]]);
table("isSuspiciousTld", T.isSuspiciousTld, [["a.top", true], ["a.TOP", true], ["top.com", false], ["", false]]);
table("safeHostname", U.safeHostname, [
  ["https://WWW.Example.com/x", "www.example.com"], ["https://paypal.com@evil.com/", "evil.com"], ["not a url", ""]
]);
table("isHighRiskUrl", U.isHighRiskUrl, [
  ["http://192.168.1.1/", true], ["https://xn--80ak6aa92e.com/", true], ["https://a.click/", true], ["https://tinyurl.com/x", true],
  ["https://a.com/verify", true], ["https://a.com/?next=login", false], ["https://a.com/news", false], ["", false]
]);
table("clamp", x => M.clamp(x, 0, 100), [[-5, 0], [50, 50], [500, 100]]);
table("unique", M.unique, [[["a", "a", "", "b"], ["a", "b"]], [undefined, []]]);
