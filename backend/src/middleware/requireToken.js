const crypto = require("crypto");

const digest = s => crypto.createHash("sha256").update(String(s)).digest();

/** 401: no bearer token was sent. 403: a token was sent and it is wrong. */
function requireToken(expected) {
  if (!expected) throw new Error("API token is required");
  const want = digest(expected);

  return (req, res, next) => {
    const m = /^Bearer +(\S+) *$/i.exec(req.get("authorization") || "");
    if (!m) {
      res.set("WWW-Authenticate", "Bearer");
      return res.status(401).json({ error: "unauthorized", message: "Missing bearer token" });
    }
    // equal-length digests, compared in constant time
    if (!crypto.timingSafeEqual(digest(m[1]), want)) {
      return res.status(403).json({ error: "forbidden", message: "Invalid token" });
    }
    next();
  };
}

module.exports = { requireToken };
