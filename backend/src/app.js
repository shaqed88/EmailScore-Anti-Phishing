// src/app.js
// Builds the Express app. server.js starts it; the tests use it directly.
const express = require("express");
const cors = require("cors");
const { requireToken } = require("./middleware/requireToken");
const emailRoutes = require("./routes/emailRoutes");

function createApp({ apiToken }) {
  const app = express();
  app.use(cors());

  // Health check: the only route that is open without a token
  app.get("/", (req, res) => {
    res.json({ message: "Backend is alive" });
  });

  // Checked before the body is parsed
  app.use(requireToken(apiToken));
  app.use(express.json({ limit: "1mb" }));

  app.use("/", emailRoutes);

  app.use((req, res) => {
    res.status(404).json({ error: "not_found", path: req.originalUrl });
  });

  app.use((err, req, res, next) => {
    // A bad request (invalid JSON, body too large) is the client's error. Its content is not logged.
    if (err.expose && err.status >= 400 && err.status < 500) {
      return res.status(err.status).json({ error: err.type || "bad_request" });
    }
    console.error("Unhandled error:", err);
    res.status(500).json({ error: "server_error", message: "Unexpected error" });
  });

  return app;
}

module.exports = { createApp };
