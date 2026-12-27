export type Profile = {
  ID: string;
  Name: string;
  Model: string;
  Version: number;
  OwnerID?: string | null;
};
export type Session = {
  ID: string;
  Title: string;
  Repository: string;
  RepositoryCommit?: string;
  EnvironmentDigest?: string;
  Prompt: string;
  Model: string;
  Status: string;
  RunnerMode: string;
  ExecutionAdapter?: string;
  ExecutionBinding?: string;
  RunnerSize: string;
  CPUMilli: number;
  MemoryMiB: number;
  QueueReason: string;
  CreatedAt: string;
  UpdatedAt: string;
  ProfileID: string;
  ProfileVersion: number;
  TeamID?: string;
  OwnerID?: string;
};
export type EligibleSize = {
  name: string;
  enabled: boolean;
  cpuMilli: number;
  memoryMiB: number;
  scratchMiB: number;
  processes: number;
  allowed: boolean;
  blockedBy: string[];
};
export type SessionEvent = {
  ID: string;
  SessionID: string;
  Kind: string;
  Message: string;
  CreatedAt: string;
};
export type TeamRole = "member" | "team_admin";
export type Team = { id: string; name: string; slug: string };
export type TeamAccess = Team & {
  role: TeamRole;
  manualRole?: TeamRole;
  managedRole?: TeamRole;
  managedUntil?: string;
};
export type UserSummary = {
  id: string;
  email: string;
  suspended: boolean;
  platformAdmin: boolean;
};
export type MemberSummary = UserSummary & {
  manualRole?: TeamRole;
  managedRole?: TeamRole;
  managedUntil?: string;
  effectiveRole?: TeamRole;
};
export type BrowserSession = {
  mode: "development" | "oidc";
  user: {
    id: string;
    email: string;
    access: {
      platformAdmin: boolean;
      teams: TeamAccess[];
      groupSync: boolean;
      refreshGroups: boolean;
    };
  } | null;
};
type Collection<T> = {
  value: T[];
  "@odata.count"?: number;
  "@odata.nextLink"?: string;
};
export type Page<T> = { items: T[]; nextOffset?: number };
async function request<T>(
  path: string,
  init?: RequestInit,
  team?: string,
): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(team ? { "X-Delegrove-Team": team } : {}),
      ...init?.headers,
    },
    cache: "no-store",
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const retry = response.headers.get("Retry-After");
    throw new Error(
      (body?.error?.message ?? `Request failed (${response.status})`) +
        (retry ? ` Retry in about ${retry} seconds.` : ""),
    );
  }
  if (response.status === 204) return undefined as T;
  return response.json();
}
function directory(path: string, q: string, offset: number) {
  return `${path}?${new URLSearchParams({ q, offset: String(offset) })}`;
}
export const api = {
  browserSession: () => request<BrowserSession>("/auth/session"),
  health: () => request<{ status: string; runnerMode: string }>("/healthz"),
  eligibleSizes: (team: string) =>
    request<{ sizes: EligibleSize[] }>(
      "/access/quotas/effective?" + new URLSearchParams({ team }),
    ),
  profiles: (team?: string) =>
    request<Collection<Profile>>(
      "/odata/Profiles?$orderby=Name",
      undefined,
      team,
    ),
  sessions: (team?: string, filter = "all", offset = 0) => {
    const params = new URLSearchParams({
      $orderby: "CreatedAt desc",
      $top: "100",
      $skip: String(offset),
      $count: "true",
    });
    if (filter === "active")
      params.set(
        "$filter",
        "Status eq 'queued' or Status eq 'running' or Status eq 'cancel_requested'",
      );
    else if (
      ["queued", "running", "succeeded", "failed", "cancelled"].includes(filter)
    )
      params.set("$filter", `Status eq '${filter}'`);
    return request<Collection<Session>>(
      "/odata/Sessions?" + params,
      undefined,
      team,
    );
  },
  events: (id: string, team?: string) =>
    request<Collection<SessionEvent>>(
      `/odata/Sessions(${id})/Events?` +
        new URLSearchParams({ $orderby: "CreatedAt desc", $top: "100" }),
      undefined,
      team,
    ),
  createSession: (
    data: {
      Title: string;
      Repository: string;
      Prompt: string;
      ProfileID: string;
      RunnerSize?: string;
      RepositoryCommit?: string;
    },
    team?: string,
  ) =>
    request<Session>(
      "/odata/Sessions",
      {
        method: "POST",
        body: JSON.stringify({ ...data, ...(team ? { TeamID: team } : {}) }),
      },
      team,
    ),
  rename: (id: string, Title: string, team?: string) =>
    request<void>(
      `/odata/Sessions(${id})`,
      { method: "PATCH", body: JSON.stringify({ Title }) },
      team,
    ),
  cancel: (id: string, team?: string) =>
    request<void>(
      `/odata/Sessions(${id})/Delegrove.Cancel`,
      { method: "POST", body: "{}" },
      team,
    ),
  adminTeams: (q = "", offset = 0) =>
    request<Page<Team>>(directory("/access/teams", q, offset)),
  adminUsers: (q = "", offset = 0) =>
    request<Page<UserSummary>>(directory("/access/users", q, offset)),
  teamMembers: (team: string, q = "", offset = 0) =>
    request<Page<MemberSummary>>(
      directory(`/access/teams/${encodeURIComponent(team)}/members`, q, offset),
    ),
  createTeam: (slug: string, name: string) =>
    request<Team>("/access/teams", {
      method: "POST",
      body: JSON.stringify({ slug, name }),
    }),
  setMembership: (team: string, user: string, role: TeamRole | "") =>
    request<void>(
      `/access/teams/${encodeURIComponent(team)}/members/${encodeURIComponent(user)}`,
      { method: "PUT", body: JSON.stringify({ role }) },
    ),
  setPlatformAdmin: (user: string, enabled: boolean) =>
    request<void>(`/access/users/${encodeURIComponent(user)}/platform-admin`, {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    }),
  setSuspended: (user: string, suspended: boolean) =>
    request<void>(`/access/users/${encodeURIComponent(user)}/suspension`, {
      method: "PUT",
      body: JSON.stringify({ suspended }),
    }),
};
