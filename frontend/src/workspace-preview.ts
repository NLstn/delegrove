import type { EnvironmentResolution } from "./api";

type Assets = Pick<
  EnvironmentResolution["manifest"],
  "instructions" | "skills" | "plugins" | "mcp"
>;

// Advisory compatibility only: the trusted workspace preactivation check is
// authoritative. The compiler deliberately accepts immutable references that
// the private workspace runtime cannot materialize yet.
export function workspacePreviewLimitations(manifest: Assets): string[] {
  const limits: string[] = [];
  if (manifest.instructions.length) limits.push("Instructions");
  if (manifest.skills.length) limits.push("Skills");
  if (manifest.plugins.length) limits.push("Plugins");
  if (manifest.mcp.length > 1) limits.push("Multiple MCP connections");
  return limits;
}
