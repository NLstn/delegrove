// The launcher accepts only an explicitly entered HTTPS DNS origin, with
// optional port, and optionally an opaque Delegrove session UUID. No arbitrary
// links, browser cookies, credentials, query strings, or runner endpoints.
export function exactOrigin(input: string): string | undefined {
  const match = /^https:\/\/([a-z0-9.-]+)(?::([0-9]{1,5}))?\/?$/i.exec(input);
  if (!match || match[0] !== input || input.length > 270) return;
  const host = match[1].toLowerCase();
  if (host.length > 253 || !/[a-z]/.test(host)) return;
  for (const label of host.split(".")) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return;
  }
  // Reject numeric terminal labels (the WHATWG browser parser may interpret
  // alternate IPv4 encodings rather than the DNS origin that was displayed).
  const final = host.split(".").pop()!;
  if (/^(?:[0-9]+|0x[0-9a-f]+)$/.test(final)) return;
  const port = match[2] ? Number(match[2]) : 443;
  if (port < 1 || port > 65535) return;
  return "https://" + host + (port === 443 ? "" : ":" + port);
}

export function browserDestination(originInput: string, sessionInput: string): string | undefined {
  const origin = exactOrigin(originInput);
  if (!origin) return;
  if (!sessionInput) return origin + "/";
  const prefix = origin + "/#session=";
  const id = sessionInput.startsWith(prefix) ? sessionInput.slice(prefix.length) : sessionInput;
  const match = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.exec(id);
  if (!match || match[0] !== id || id === "00000000-0000-0000-0000-000000000000") return;
  return prefix + id.toLowerCase();
}

// Both destinations are derived from the same user-selected canonical HTTPS
// origin. The socket never uses a pasted arbitrary URL or browser credentials.
export function conversationDestination(originInput: string, sessionInput: string) {
  const origin = exactOrigin(originInput);
  const target = browserDestination(originInput, sessionInput);
  if (!origin || !target || !sessionInput) return;
  return { origin, sessionId: target.slice((origin + "/#session=").length),
    socket: "wss://" + origin.slice("https://".length) + "/desktop/conversation" };
}

export function pairingBrowserDestination(origin: string, challenge: string): string | undefined {
  if (exactOrigin(origin) !== origin || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(challenge) ||
      challenge.length !== 36 || challenge === "00000000-0000-0000-0000-000000000000") return;
  // No comparison code, session data, cookie or credential in the URL.
  return origin + "/#desktop-pair=" + challenge;
}
