FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/tattle .

FROM scratch
COPY --from=build /out/tattle /usr/bin/tattle
ENTRYPOINT ["/usr/bin/tattle"]
