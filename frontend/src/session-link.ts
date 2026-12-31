// The fragment carries only an opaque session identifier, never credentials,
// repository data or an authorization decision. The selected team stays explicit.
export function sessionLink(hash: string): string | null | undefined {
  if (!hash.startsWith("#session=")) return undefined;
  const match = /^#session=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i.exec(hash);
  return match && match[0] === hash && match[1] !== "00000000-0000-0000-0000-000000000000" ? match[1].toLowerCase() : null;
}

const key = "delegrove.pending-session-link";
const lifetime = 10 * 60 * 1000;
type LinkStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

// Same-tab, short-lived navigation intent across a full-page OIDC redirect.
// Failure to access storage must not prevent ordinary sign-in.
export function rememberSessionLink(storage: LinkStorage, hash: string, now: number) {
  try {
    storage.removeItem(key);
    const id = sessionLink(hash);
    if (id) storage.setItem(key, JSON.stringify({ id, until: now + lifetime }));
    const challenge = desktopPairingLink(hash);
    if (challenge) storage.setItem(key, JSON.stringify({ challenge, until: now + 5 * 60 * 1000 }));
  } catch { /* Optional navigation convenience only. */ }
}

export function takeSessionLink(storage: LinkStorage, now: number): string | undefined {
  try {
    const raw = storage.getItem(key);
    storage.removeItem(key);
    if (!raw || raw.length > 256) return;
    const value = JSON.parse(raw);
    if (!value || typeof value !== "object" || !Number.isSafeInteger(value.until) || value.until <= now) return;
    if (typeof value.challenge === "string" && Object.keys(value).length === 2 && value.until <= now + 5 * 60 * 1000) {
      const challenge = desktopPairingLink("#desktop-pair=" + value.challenge);
      if (challenge) return "#desktop-pair=" + challenge;
    }
    if (typeof value.id !== "string" || Object.keys(value).length !== 2 || value.until > now + lifetime) return;
    const id = sessionLink("#session=" + value.id);
    if (id) return "#session=" + id;
  } catch { /* No usable navigation intent. */ }
}

// A desktop comparison challenge is an opaque navigation intent, never a
// credential. It uses a shorter lifetime than normal session links.
export function desktopPairingLink(hash: string): string | null | undefined {
  if (!hash.startsWith("#desktop-pair=")) return undefined;
  const match = /^#desktop-pair=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(hash);
  return match && match[0] === hash && match[1] !== "00000000-0000-0000-0000-000000000000" ? match[1] : null;
}
