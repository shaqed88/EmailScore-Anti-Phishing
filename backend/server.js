// server.js
require("dotenv").config();
const { createApp } = require("./src/app");

const MIN_TOKEN_CHARS = 32;
const apiToken = String(process.env.API_TOKEN || "").trim();

// Without a token anyone with the address could use the server, so it does not start
if (apiToken.length < MIN_TOKEN_CHARS) {
  console.error(`API_TOKEN is missing or shorter than ${MIN_TOKEN_CHARS} characters. Set it in .env (see .env.example).`);
  process.exit(1);
}

const PORT = Number(process.env.PORT) || 8000;
createApp({ apiToken }).listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
