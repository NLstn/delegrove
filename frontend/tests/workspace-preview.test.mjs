import test from "node:test";
import assert from "node:assert/strict";
import { workspacePreviewLimitations } from "../src/workspace-preview.ts";

const asset = {ref: {kind: "skill", name: "synthetic", digest: "sha256:fixture"}};
const empty = {instructions: [], skills: [], plugins: [], mcp: []};
test("compiled but currently unsupported assets are explicit", () => {
  assert.deepEqual(workspacePreviewLimitations(empty), []);
  assert.deepEqual(workspacePreviewLimitations({...empty, instructions: [asset], skills: [asset], plugins: [asset], mcp: [asset, asset]}),
    ["Executable plugins", "Multiple MCP connections"]);
  assert.deepEqual(workspacePreviewLimitations({...empty, mcp: [asset]}), []);
  assert.deepEqual(workspacePreviewLimitations({...empty, plugins: [asset]}), ["Executable plugins"]);
  assert.deepEqual(workspacePreviewLimitations({...empty, instructions:[asset],skills:[asset]}),[]);
  assert.deepEqual(workspacePreviewLimitations({...empty, skills:[{ref:{...asset.ref,name:"Bad_ID"}}]}),["Skill IDs outside lowercase kebab-case"]);
  assert.deepEqual(workspacePreviewLimitations({...empty, instructions:Array(17).fill(asset)}),["More than 16 instruction or skill selections"]);
});
