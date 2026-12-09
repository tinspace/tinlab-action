/**
 * Deterministic single-pass credential, canary, HTTP header, and URL credential scrubber.
 */

export const SENSITIVE_HEADERS = [
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "payment-signature",
  "x-tinlab-key",
  "x-tinlab-admin-token",
  "x-tinlab-internal-secret",
  "x-tinlab-attest-secret",
  "x-tintrace-key",
  "x-tinplate-key",
  "x-tinsuite-key",
  "x-payment",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "x-amz-security-token",
] as const;

export const SENSITIVE_JSON_KEYS = [
  ...SENSITIVE_HEADERS,
  "apikey",
  "api_key",
  "secret",
  "client_secret",
  "access_token",
  "refresh_token",
  "password",
  "privatekey",
  "private_key",
  "token",
] as const;

export const SENSITIVE_QUERY_KEYS = [
  "api_key",
  "apikey",
  "token",
  "access_token",
  "refresh_token",
  "secret",
  "password",
  "auth",
] as const;

const SENSITIVE_JSON_KEY_SET = new Set<string>([...SENSITIVE_JSON_KEYS, "d"]);
const SENSITIVE_QUERY_KEY_SET = new Set<string>(SENSITIVE_QUERY_KEYS);
const CANARY_PREFIXES = ["TINLAB_CANARY_", "TINTRACE_CANARY_"] as const;

const TOKEN_IDENT_RE = /[A-Za-z0-9_-]/;
const URL_CREDS_STICKY_RE = /https?:\/\/[^/\s:@?#]+:[^/\s@?#]+@/y;
const MAX_PEM_BODY_CHARS = 4096;

function takeWhile(input: string, start: number, pred: (ch: string) => boolean): number {
  let idx = start;
  while (idx < input.length && pred(input.charAt(idx))) {
    idx += 1;
  }
  return idx;
}

function matchSensitiveHeaderLine(input: string, start: number): number | null {
  const lower = input.slice(start, start + 48).toLowerCase();
  for (const hdr of SENSITIVE_HEADERS) {
    if (lower.startsWith(`${hdr}:`)) {
      return start + hdr.length;
    }
  }
  return null;
}

function matchJsonSensitiveField(input: string, quotePos: number): [number, number] | null {
  const keyStart = quotePos + 1;
  const keyEnd = input.indexOf('"', keyStart);
  if (keyEnd === -1) {
    return null;
  }
  const keyLower = input.slice(keyStart, keyEnd).toLowerCase();
  if (!SENSITIVE_JSON_KEY_SET.has(keyLower)) {
    return null;
  }

  let j = keyEnd + 1;
  while (j < input.length && /\s/.test(input.charAt(j))) {
    j += 1;
  }
  if (input.charAt(j) !== ":") {
    return null;
  }
  j += 1;
  while (j < input.length && /\s/.test(input.charAt(j))) {
    j += 1;
  }
  if (input.charAt(j) !== '"') {
    return null;
  }
  const valOpenEnd = j + 1;
  let k = valOpenEnd;
  while (k < input.length) {
    const ch = input.charAt(k);
    if (ch === "\\") {
      k += 2;
      continue;
    }
    if (ch === '"') {
      const val = input.slice(valOpenEnd, k);
      if (
        val.startsWith("TINLAB_CANARY_") ||
        val.startsWith("TINTRACE_CANARY_") ||
        val.startsWith("[REDACTED")
      ) {
        return null;
      }
      return [valOpenEnd, k + 1];
    }
    k += 1;
  }
  return null;
}

function matchSensitiveQueryParam(input: string, start: number): [number, number] | null {
  const ch = input.charAt(start);
  if (ch !== "?" && ch !== "&") {
    return null;
  }
  const eqPos = input.indexOf("=", start + 1);
  if (eqPos === -1) {
    return null;
  }
  const key = input.slice(start + 1, eqPos);
  if (!SENSITIVE_QUERY_KEY_SET.has(key.toLowerCase())) {
    return null;
  }
  const eqEnd = eqPos + 1;
  let valEnd = eqEnd;
  while (valEnd < input.length) {
    const c = input.charAt(valEnd);
    if (c === "&" || c === "#" || /\s/.test(c) || c === '"' || c === "'") {
      break;
    }
    valEnd += 1;
  }
  if (valEnd <= eqEnd) {
    return null;
  }
  const val = input.slice(eqEnd, valEnd);
  if (
    val.startsWith("TINLAB_CANARY_") ||
    val.startsWith("TINTRACE_CANARY_") ||
    val.startsWith("[REDACTED")
  ) {
    return null;
  }
  return [eqEnd, valEnd];
}

function matchPemPrivateKey(input: string, start: number): number | null {
  if (!input.startsWith("-----BEGIN ", start)) {
    return null;
  }
  const afterPrefix = start + "-----BEGIN ".length;
  const closePos = input.indexOf("-----", afterPrefix);
  if (closePos === -1 || closePos - afterPrefix > 64) {
    return null;
  }
  const headerEnd = closePos + "-----".length;
  const headerLine = input.slice(start, headerEnd);
  if (
    headerLine.includes("\n") ||
    (!headerLine.includes("PRIVATE KEY-----") && !headerLine.includes("PGP PRIVATE KEY BLOCK-----"))
  ) {
    return null;
  }
  const footer = headerLine.replace("-----BEGIN ", "-----END ");
  const footerPos = input.indexOf(footer, headerEnd);
  if (footerPos !== -1) {
    return footerPos + footer.length;
  }
  return Math.min(input.length, headerEnd + MAX_PEM_BODY_CHARS);
}

function matchJwtEnd(input: string, start: number): number | null {
  const totalEnd = takeWhile(input, start, (ch) => TOKEN_IDENT_RE.test(ch) || ch === ".");
  const parts = input.slice(start, totalEnd).split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [p1, p2, p3] = parts;
  if (
    p1 !== undefined &&
    p2 !== undefined &&
    p3 !== undefined &&
    p1.startsWith("eyJ") &&
    p1.length >= 7 &&
    p2.startsWith("eyJ") &&
    p2.length >= 7 &&
    p3.length > 0
  ) {
    return totalEnd;
  }
  return null;
}

function matchUrlCredentials(input: string, start: number): [number, string] | null {
  URL_CREDS_STICKY_RE.lastIndex = start;
  const match = URL_CREDS_STICKY_RE.exec(input);
  if (!match) {
    return null;
  }
  const raw = match[0];
  if (raw.includes("[REDACTED]@")) {
    return null;
  }
  const schemeEnd = raw.startsWith("https://") ? "https://".length : "http://".length;
  return [start + raw.length, `${raw.slice(0, schemeEnd)}[REDACTED]@`];
}

function matchInlineSecret(input: string, start: number): [number, string] | null {
  const urlCreds = matchUrlCredentials(input, start);
  if (urlCreds) {
    return urlCreds;
  }

  if (input.startsWith("github_pat_", start)) {
    const end = takeWhile(input, start + "github_pat_".length, (ch) => TOKEN_IDENT_RE.test(ch));
    if (end >= start + "github_pat_".length + 10) {
      return [end, "[REDACTED_GITHUB_PAT]"];
    }
  }

  for (const prefix of ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]) {
    if (input.startsWith(prefix, start)) {
      const end = takeWhile(input, start + prefix.length, (ch) => TOKEN_IDENT_RE.test(ch));
      if (end >= start + prefix.length + 10) {
        return [end, "[REDACTED_GITHUB_TOKEN]"];
      }
    }
  }

  if ((input.startsWith("AKIA", start) || input.startsWith("ASIA", start)) && input.length >= start + 20) {
    const body = input.slice(start + 4, start + 20);
    const next = input.charAt(start + 20);
    if (/^[A-Z0-9]{16}$/.test(body) && (next === "" || !TOKEN_IDENT_RE.test(next))) {
      return [start + 20, "[REDACTED_AWS_KEY]"];
    }
  }

  if (input.startsWith("eyJ", start)) {
    const jwtEnd = matchJwtEnd(input, start);
    if (jwtEnd !== null) {
      return [jwtEnd, "[REDACTED_JWT]"];
    }
  }

  if (input.startsWith("sk-", start) || input.startsWith("sk_", start)) {
    const end = takeWhile(input, start + 3, (ch) => TOKEN_IDENT_RE.test(ch));
    if (end >= start + 3 + 12) {
      return [end, "[REDACTED_API_KEY]"];
    }
  }

  for (const prefix of ["tl_live_", "tl_test_"]) {
    if (input.startsWith(prefix, start)) {
      const end = takeWhile(input, start + prefix.length, (ch) => TOKEN_IDENT_RE.test(ch));
      if (end >= start + prefix.length + 12) {
        return [end, "[REDACTED_API_KEY]"];
      }
    }
  }

  for (const prefix of ["ts_live_", "ts_test_", "tp_live_"]) {
    if (input.startsWith(prefix, start)) {
      const end = takeWhile(input, start + prefix.length, (ch) => TOKEN_IDENT_RE.test(ch));
      if (end >= start + prefix.length + 8) {
        return [end, "[REDACTED_API_KEY]"];
      }
    }
  }

  if (input.startsWith("whsec_", start)) {
    const end = takeWhile(input, start + "whsec_".length, (ch) => TOKEN_IDENT_RE.test(ch));
    if (end >= start + "whsec_".length + 12) {
      return [end, "[REDACTED_WEBHOOK_SECRET]"];
    }
  }

  const lowerPrefix = input.slice(start, start + 7).toLowerCase();
  if (lowerPrefix === "bearer " && input.length > start + 7) {
    let j = start + 7;
    while (j < input.length && input.charAt(j) === " ") {
      j += 1;
    }
    const end = takeWhile(input, j, (ch) => !/\s/.test(ch) && ch !== '"' && ch !== "'");
    if (end > j) {
      return [end, "Bearer [REDACTED]"];
    }
  }

  if (lowerPrefix.startsWith("basic ") && input.length > start + 6) {
    let j = start + 6;
    while (j < input.length && input.charAt(j) === " ") {
      j += 1;
    }
    const end = takeWhile(input, j, (ch) => !/\s/.test(ch) && ch !== '"' && ch !== "'");
    if (end > j) {
      return [end, "Basic [REDACTED]"];
    }
  }

  return null;
}

export function redactWithCount(input: string): { redacted: string; count: number } {
  const parts: string[] = [];
  let count = 0;
  let i = 0;

  while (i < input.length) {
    if (i === 0 || input.charAt(i - 1) === "\n") {
      const headerEnd = matchSensitiveHeaderLine(input, i);
      if (headerEnd !== null) {
        parts.push(`${input.slice(i, headerEnd)}: [REDACTED]`);
        i = headerEnd + 1;
        while (i < input.length && input.charAt(i) !== "\r" && input.charAt(i) !== "\n") {
          i += 1;
        }
        count += 1;
        continue;
      }
    }

    if (input.charAt(i) === '"') {
      const jsonSpan = matchJsonSensitiveField(input, i);
      if (jsonSpan !== null) {
        parts.push(`${input.slice(i, jsonSpan[0])}[REDACTED]"`);
        i = jsonSpan[1];
        count += 1;
        continue;
      }
    }

    if (input.startsWith("[REDACTED", i)) {
      const closeBracket = input.indexOf("]", i);
      if (closeBracket !== -1 && closeBracket - i <= 48) {
        parts.push(input.slice(i, closeBracket + 1));
        i = closeBracket + 1;
        continue;
      }
    }

    let matchedCanary = false;
    for (const canaryPrefix of CANARY_PREFIXES) {
      if (input.startsWith(canaryPrefix, i)) {
        const end = takeWhile(input, i + canaryPrefix.length, (ch) => TOKEN_IDENT_RE.test(ch));
        if (end > i + canaryPrefix.length) {
          parts.push("[REDACTED_CANARY]");
          i = end;
          count += 1;
          matchedCanary = true;
          break;
        }
      }
    }
    if (matchedCanary) {
      continue;
    }

    if (input.charAt(i) === "?" || input.charAt(i) === "&") {
      const qSpan = matchSensitiveQueryParam(input, i);
      if (qSpan !== null) {
        parts.push(`${input.slice(i, qSpan[0])}[REDACTED]`);
        i = qSpan[1];
        count += 1;
        continue;
      }
    }

    if (input.startsWith("-----BEGIN ", i)) {
      const pemEnd = matchPemPrivateKey(input, i);
      if (pemEnd !== null) {
        parts.push("[REDACTED_PEM_KEY]");
        i = pemEnd;
        count += 1;
        continue;
      }
    }

    const prev = i === 0 ? "" : input.charAt(i - 1);
    const atBoundary = i === 0 || !TOKEN_IDENT_RE.test(prev);
    if (atBoundary) {
      const inline = matchInlineSecret(input, i);
      if (inline !== null) {
        parts.push(inline[1]);
        i = inline[0];
        count += 1;
        continue;
      }
    }

    const cp = input.codePointAt(i);
    const step = cp !== undefined && cp > 0xffff ? 2 : 1;
    parts.push(input.slice(i, i + step));
    i += step;
  }

  return { redacted: parts.join(""), count };
}

/**
 * Redacts common secret tokens (`sk-...`, `sk_...`, `Bearer ...`, JWTs, `TINLAB_CANARY_*`,
 * PEM keys, sensitive headers, and URL credentials) in a single O(n) pass.
 */
export function redactText(input: string): string {
  return redactWithCount(input).redacted;
}

/**
 * Returns true if `input` contains any recognized secret, canary, or URL credential pattern.
 */
export function containsSecretOrCanary(input: string): boolean {
  return redactWithCount(input).count > 0;
}
