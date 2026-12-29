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
  if (manifest.plugins.length) limits.push("Executable plugins");
  if (manifest.mcp.length > 1) limits.push("Multiple MCP connections");
  if (manifest.instructions.length + manifest.skills.length > 16)
    limits.push("More than 16 instruction or skill selections");
  if (manifest.skills.some(({ ref }) => !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(ref.name) || ref.name.length>63))
    limits.push("Skill IDs outside lowercase kebab-case");
  return limits;
}
