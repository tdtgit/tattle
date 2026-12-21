// Fetch a different famous website every 3 seconds.
const https = require("node:https");

const domains = (process.env.TATTLE_DOMAINS || "google.com,apple.com,microsoft.com,amazon.com,cloudflare.com,github.com,mozilla.org,wikipedia.org")
  .split(",").map((s) => s.trim()).filter(Boolean);
const intervalMs = Number(process.env.TATTLE_INTERVAL_MS) || 3000;
const socketHoldMs = 450; // longer than tattle's 200ms macOS lsof poll
let next = 0;

function fetchOnce() {
  const domain = domains[next++ % domains.length];
  const at = new Date().toISOString();
  const started = Date.now();
  const agent = new https.Agent({ keepAlive: true });
  let finished = false;

  const finish = () => {
    if (finished) return;
    finished = true;
    setTimeout(() => agent.destroy(), socketHoldMs);
  };

  const req = https.request({
    hostname: domain,
    port: 443,
    path: "/",
    method: "GET",
    servername: domain,
    headers: { Host: domain, "User-Agent": "tattle-demo" },
    agent,
    timeout: 10000,
  }, (res) => {
    let bytes = 0;
    res.on("data", (chunk) => { bytes += chunk.length; });
    res.on("end", () => {
      console.log(`${at} ${domain} ${res.statusCode} ${bytes} bytes ${Date.now() - started}ms`);
      finish();
    });
  });
  req.on("timeout", () => req.destroy(new Error("timeout")));
  req.on("error", (err) => {
    console.error(`${at} ${domain} error: ${err.message}`);
    finish();
  });
  req.end();
}

fetchOnce();
setInterval(fetchOnce, intervalMs);
