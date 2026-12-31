# Build locally or in CI. Deploy only the immutable digest of the result.
FROM node:24-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm test && npm run build

FROM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS go-build
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum ./
RUN go mod download && go mod verify
COPY backend/ ./
RUN CGO_ENABLED=1 go build -trimpath -o /out/server ./cmd/server && \
    CGO_ENABLED=1 go build -trimpath -o /out/worker ./cmd/worker && \
    CGO_ENABLED=1 go build -trimpath -o /out/workspace-control ./cmd/workspace-control && \
    CGO_ENABLED=1 go build -trimpath -o /out/workspace-worker ./cmd/workspace-worker && \
    CGO_ENABLED=1 go build -trimpath -o /out/workspace-publication ./cmd/workspace-publication && \
    CGO_ENABLED=1 go build -trimpath -o /out/operator-audit ./cmd/operator-audit && \
    CGO_ENABLED=1 go build -trimpath -o /out/operator-quarantine ./cmd/operator-quarantine

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# The trusted artifact collector constructs isolated Git trees and patches.
# Git is a runtime dependency, not just a build/test dependency.
RUN apt-get update && apt-get install -y --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/* && \
    printf 'delegrove:x:65532:65532:Delegrove:/nonexistent:/usr/sbin/nologin\n' >> /etc/passwd && \
    printf 'delegrove:x:65532:\n' >> /etc/group
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-build /out/server /usr/local/bin/delegrove-server
COPY --from=go-build /out/worker /usr/local/bin/delegrove-worker
COPY --from=go-build /out/workspace-control /usr/local/bin/delegrove-workspace-control
COPY --from=go-build /out/workspace-worker /usr/local/bin/delegrove-workspace-worker
COPY --from=go-build /out/workspace-publication /usr/local/bin/delegrove-workspace-publication
COPY --from=go-build /out/operator-audit /usr/local/bin/delegrove-operator-audit
COPY --from=go-build /out/operator-quarantine /usr/local/bin/delegrove-operator-quarantine
COPY --from=web /src/frontend/dist /app/frontend
ENV FRONTEND_DIR=/app/frontend
WORKDIR /app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/delegrove-server"]
