import test from "node:test";
import assert from "node:assert/strict";
import { workspacePreviewLimitations } from "../src/workspace-preview.ts";

const asset = {ref: {kind: "skill", name: "synthetic", digest: "sha256:fixture"}};
const empty = {instructions: [], skills: [], plugins: [], mcp: []};
test("compiled but currently unsupported assets are explicit", () => {
  assert.deepEqual(workspacePreviewLimitations(empty), []);
  assert.deepEqual(workspacePreviewLimitations({...empty, instructions: [asset], skills: [asset], plugins: [asset], mcp: [asset, asset]}),
    ["Instructions", "Skills", "Plugins", "Multiple MCP connections"]);
  assert.deepEqual(workspacePreviewLimitations({...empty, mcp: [asset]}), []);
  assert.deepEqual(workspacePreviewLimitations({...empty, plugins: [asset]}), ["Plugins"]);
});
