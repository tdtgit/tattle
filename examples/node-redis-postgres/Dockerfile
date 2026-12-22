FROM golang:1.27-alpine AS tattle
WORKDIR /src
COPY go.mod main.go ./
COPY internal ./internal
RUN CGO_ENABLED=0 go build -o /tattle .

FROM node:20-alpine
COPY --from=tattle /tattle /usr/local/bin/tattle
WORKDIR /app
COPY examples/node-redis-postgres/package.json ./
RUN npm install --omit=dev
COPY examples/node-redis-postgres/index.js ./
USER node
CMD ["tattle", "run", "--report", "/tmp/tattle-report.json", "--snapshot-interval", "5", "--grace", "10", "--", "node", "index.js"]
