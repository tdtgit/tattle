# node-redis-postgres

Node app that writes a visit row to Postgres and bumps a counter in Redis every
2 seconds. Compose waits for both healthchecks before starting the app.

The app container runs under `tattle` on Linux, so its seccomp backend records
every outbound connection (Postgres `5432`, Redis `6379`, DNS `53`) and writes
a report snapshot to `/tmp/tattle-report.json` every 5 seconds.

```sh
docker compose up --build -d
docker compose logs -f app

# tattle report from inside the container
docker compose exec app cat /tmp/tattle-report.json

# peek at state while it runs
docker compose exec postgres psql -U app -d app -c 'select count(*) from visits;'
docker compose exec redis redis-cli get visits:total

docker compose down -v   # -v drops the named volumes
```

`security_opt: seccomp:unconfined` is on the `app` service because tattle
installs its own seccomp filter, which Docker's default profile blocks.

On macOS, wrapping `docker compose up` with a host `tattle` only sees Docker
Desktop's outbound traffic, not container-to-container connections.
