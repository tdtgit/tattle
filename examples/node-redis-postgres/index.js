// Every tick: append a row to Postgres and update a live counter in Redis.
const { Pool } = require("pg");
const Redis = require("ioredis");

const db = new Pool({ connectionString: process.env.DATABASE_URL });
const redis = new Redis(process.env.REDIS_URL);
const intervalMs = Number(process.env.INTERVAL_MS) || 2000;

async function tick() {
  const { rows: [visit] } = await db.query(
    "INSERT INTO visits (note) VALUES ($1) RETURNING id, created_at",
    [`visit ${new Date().toISOString()}`]
  );
  const total = await redis.incr("visits:total");
  const recent = await db.query(
    "SELECT id, note FROM visits ORDER BY id DESC LIMIT 3"
  );
  console.log(
    `visit #${visit.id} (redis total=${total}) recent=` +
    recent.rows.map((r) => r.id).join(",")
  );
}

async function main() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS visits (
      id bigserial PRIMARY KEY,
      note text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    )
  `);

  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    clearInterval(timer);
    await Promise.allSettled([db.end(), redis.quit()]);
    process.exit(0);
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);

  // Keep ticking even if one dependency briefly drops; compose restarts on exit.
  const run = async () => {
    try {
      await tick();
    } catch (err) {
      console.error(`tick failed: ${err.message}`);
    }
  };
  await run();
  const timer = setInterval(run, intervalMs);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
