FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
ARG OPENCODE_VERSION=2.2.0
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* && npm install -g --allow-scripts=@opencode/cli --strict-allow-scripts @opencode/cli@${OPENCODE_VERSION}
COPY --chmod=755 entrypoint.sh /usr/local/bin/agent-entrypoint
USER node
WORKDIR /home/node
ENTRYPOINT ["/usr/local/bin/agent-entrypoint"]
