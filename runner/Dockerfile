FROM node:24-bookworm-slim
ARG OPENCODE_VERSION=2.2.0
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* && npm install -g @opencode/cli@${OPENCODE_VERSION}
COPY --chmod=755 entrypoint.sh /usr/local/bin/agent-entrypoint
USER node
WORKDIR /home/node
ENTRYPOINT ["/usr/local/bin/agent-entrypoint"]
