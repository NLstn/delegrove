#!/bin/sh
set -eu
git clone --depth=1 -- "$1" workspace
cd workspace
exec opencode run --standalone --model "$AGENT_MODEL" --format json -- "$2"
