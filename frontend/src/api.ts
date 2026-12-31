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
  RunnerSizeRevision?: string;
  RunnerWeightMilli?: number;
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
  weightMilli?: number;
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
      ["queued", "running", "succeeded", "suspended", "failed", "cancelled"].includes(filter)
    )
      params.set("$filter", `Status eq '${filter}'`);
    return request<Collection<Session>>(
      "/odata/Sessions?" + params,
      undefined,
      team,
    );
  },
  session: (id: string, team?: string, signal?: AbortSignal) =>
    request<Session>(`/odata/Sessions(${id})`, { signal, redirect: "error", credentials: "same-origin" }, team),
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

export type EnvironmentAssetKind = "instruction" | "skill" | "plugin" | "mcp";
export type EnvironmentAsset = {
  kind: EnvironmentAssetKind;
  name: string;
  digest: string;
};
export type EnvironmentApproval = {
  ref: EnvironmentAsset;
  package?: string;
  integrity?: string;
  binding?: string;
  credentialName?: string;
};
export type EnvironmentPreferences = {
  model?: string | null;
  defaultAgent?: "build" | "plan" | null;
  snapshots?: boolean | null;
  maxOutputLines?: number | null;
  maxOutputBytes?: number | null;
  instructions?: EnvironmentAsset[] | null;
  skills?: EnvironmentAsset[] | null;
  plugins?: EnvironmentAsset[] | null;
  mcp?: EnvironmentAsset[] | null;
};
export type PersonalProfile = {
  id: string;
  name: string;
  version: number;
  preferences: EnvironmentPreferences;
};
export type EnvironmentResolution = {
  manifest: {
    modelAlias: string;
    settings: {
      defaultAgent: string;
      snapshots: boolean;
      maxOutputLines: number;
      maxOutputBytes: number;
    };
    instructions: EnvironmentApproval[];
    skills: EnvironmentApproval[];
    plugins: EnvironmentApproval[];
    mcp: EnvironmentApproval[];
  };
  manifestDigest: string;
  sources: {
    scope: string;
    id: string;
    version: number;
    commit?: string;
    digest: string;
  }[];
  resolutionDigest: string;
};
export type EnvironmentPreview = {
  resolution?: EnvironmentResolution;
  conflict?: string;
  fieldSources?: Record<string, string>;
};
export type EnvironmentCatalog = {
  models: string[];
  assets: EnvironmentApproval[];
  profiles: PersonalProfile[];
  template?: EnvironmentResolution;
  templateConflict?: string;
};
export type EnvironmentHistory = {
  revisions: { version: number; preferences: EnvironmentPreferences }[];
  nextBefore?: number;
};
export const environments = {
  catalog: (team: string) =>
    request<EnvironmentCatalog>("/environments/catalog", undefined, team),
  preview: (
    team: string,
    preferences: EnvironmentPreferences,
    repository?: string,
    commit?: string,
  ) =>
    request<EnvironmentPreview>(
      "/environments/preview",
      {
        method: "POST",
        body: JSON.stringify({ preferences, repository, commit }),
      },
      team,
    ),
  publish: (
    team: string,
    id: string,
    name: string,
    preferences: EnvironmentPreferences,
    expectedVersion: number,
  ) =>
    request<PersonalProfile>(
      id
        ? "/environments/profiles/" + id + "/revisions"
        : "/environments/profiles",
      {
        method: "POST",
        body: JSON.stringify({ name, preferences, expectedVersion }),
      },
      team,
    ),
  history: (team: string, id: string, before?: number) =>
    request<EnvironmentHistory>(
      "/environments/profiles/" +
        id +
        "/revisions" +
        (before ? "?before=" + before : ""),
      undefined,
      team,
    ),
  rollback: (
    team: string,
    id: string,
    expectedVersion: number,
    targetVersion: number,
  ) =>
    request<PersonalProfile>(
      "/environments/profiles/" + id + "/rollback",
      {
        method: "POST",
        body: JSON.stringify({ expectedVersion, targetVersion }),
      },
      team,
    ),
};

export type UsageSummary = {
  executions: number;
  failedStarts: number;
  infrastructureFailures: number;
  allocationKnown: number;
  weightedKnown: number;
  queueKnown: number;
  cpuObserved: number;
  memoryObserved: number;
  allocatedSeconds: number | null;
  weightedMinutes: number | null;
  queueWaitSeconds: number | null;
  measuredCPUSeconds: number | null;
  peakMemoryBytes: number | null;
};
export type UsageEntry = {
  executionId: string;
  sessionId: string;
  adapter: string;
  sizeName: string;
  sizeRevision: string;
  weightMilli: number;
  legacySize: boolean;
  releasedAt: string;
  allocatedSeconds: number | null;
  weightedMinutes: number | null;
  queueWaitSeconds: number | null;
  measuredCPUSeconds: number | null;
  peakMemoryBytes: number | null;
  outcome: string;
  endReason: string;
  failedStart: boolean;
  infrastructureFailure: boolean;
};
export type UsageView = {
  from: string;
  through: string;
  personal: UsageSummary;
  team?: UsageSummary;
  recent: UsageEntry[];
};
export const usage = (team: string) =>
  request<UsageView>("/access/usage?" + new URLSearchParams({ team }));

export type PersonalConnection = {
  name: string;
  label: string;
  audience?: string;
  revision: number;
  state: "disconnected" | "connected" | "reconnect_required";
  verifiedAt?: string;
  allowed: boolean;
  cleanupPending: boolean;
};
export type ConnectionList = {
  enabled: boolean;
  connections: PersonalConnection[];
};
export const connections = {
  list: (team: string) =>
    request<ConnectionList>("/connections/", undefined, team),
  put: (team: string, name: string, revision: number, credential: string) =>
    request<PersonalConnection>(
      `/connections/${encodeURIComponent(name)}`,
      { method: "PUT", body: JSON.stringify({ revision, credential }) },
      team,
    ),
  test: (team: string, name: string, revision: number) =>
    request<PersonalConnection>(
      `/connections/${encodeURIComponent(name)}/test`,
      { method: "POST", body: JSON.stringify({ revision }) },
      team,
    ),
  disconnect: (team: string, name: string, revision: number) =>
    request<PersonalConnection>(
      `/connections/${encodeURIComponent(name)}/disconnect`,
      { method: "POST", body: JSON.stringify({ revision }) },
      team,
    ),
};

export type ModelUsageSummary = {
  truncated: boolean;
  attempts: number;
  gatewayReceipts: number;
  known: number;
  unknown: number;
  staleKnown: number;
  spendUsd: string | null;
  promptTokens: string | null;
  completionTokens: string | null;
  totalTokens: string | null;
  oldestObservedAt: string | null;
  latestObservedAt: string | null;
};
export type ModelUsageEntry = {
  attemptId: string;
  sessionId: string;
  executionId: string;
  modelAlias: string;
  attemptState: string;
  finishedAt: string;
  checkStatus: string;
  spendUsd: string | null;
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
  observedAt: string | null;
  lastCheckedAt: string | null;
  nextCheckAt: string | null;
};
export type ModelUsageView = {
  from: string;
  through: string;
  sessionId?: string;
  personal: ModelUsageSummary;
  team?: ModelUsageSummary;
  recent: ModelUsageEntry[];
};
export const modelUsage = (team: string, session?: string) => {
  const query = new URLSearchParams({ team });
  if (session) query.set("session", session);
  return request<ModelUsageView>("/access/model-usage?" + query);
};
