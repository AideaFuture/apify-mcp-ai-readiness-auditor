/**
 * Strict SSRF guard protecting zero-browser outbound HTTP fetches against:
 * - Non-HTTP(S) schemes (file:, gopher:, ftp:, data:, javascript:)
 * - Embedded credentials (user:pass@host)
 * - Loopback, private RFC 1918, link-local / cloud metadata (169.254.169.254),
 *   CGNAT (100.64.0.0/10), IPv6 ULA/link-local/mapped-IPv4 private targets
 * - DNS resolution to private/reserved IPs
 * - Redirect hops pointing to private/metadata origins (manual redirect following)
 */

import dns from "node:dns/promises";
import net from "node:net";

export const MAX_REDIRECTS = 3;
export const DEFAULT_FETCH_TIMEOUT_MS = 6000;
export const MAX_RESPONSE_BYTES = 1_000_000; // 1 MB safety ceiling per endpoint

export class SsrfError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SsrfError";
    this.code = code;
  }
}

function parseIpv4Octets(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isLoopbackIp(ip) {
  const normalized = String(ip ?? "").toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "::1") return true;
  if (normalized.startsWith("::ffff:")) {
    return isLoopbackIp(normalized.slice(7));
  }
  const v4 = parseIpv4Octets(normalized);
  return Boolean(v4 && v4[0] === 127);
}

export function isPrivateOrReservedIp(ip, { allowLoopbackForTest = false } = {}) {
  const normalized = String(ip ?? "").toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!normalized) return true;

  if (allowLoopbackForTest && isLoopbackIp(normalized)) {
    return false;
  }

  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
  if (normalized.startsWith("::ffff:")) {
    const tail = normalized.slice(7);
    if (net.isIPv4(tail)) {
      return isPrivateOrReservedIp(tail, { allowLoopbackForTest });
    }
    // Hex form e.g. ::ffff:7f00:1 or ::ffff:a9fe:a9fe
    const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (m) {
      const hi = parseInt(m[1], 16);
      const lo = parseInt(m[2], 16);
      const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIp(dotted, { allowLoopbackForTest });
    }
    return true;
  }

  const v4 = parseIpv4Octets(normalized);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC 1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
    if (a >= 224) return true; // multicast & reserved (224.0.0.0+)
    return false;
  }

  if (net.isIPv6(normalized)) {
    if (normalized === "::" || normalized === "::1") return true;
    const firstHextet = parseInt(normalized.split(":")[0] || "0", 16);
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (normalized.startsWith("2001:db8:")) return true; // documentation
    return false;
  }

  return true;
}

export function normalizeTargetOrigin(rawInput) {
  let candidate = String(rawInput ?? "").trim();
  if (!candidate) {
    throw new SsrfError("INVALID_URL", "Target URL/domain cannot be empty");
  }
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SsrfError("INVALID_URL", `Invalid URL: ${rawInput}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfError("BLOCKED_SCHEME", `Scheme '${parsed.protocol}' is forbidden; only http/https allowed`);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfError("BLOCKED_CREDENTIALS", "Embedded URL credentials are forbidden");
  }
  return parsed;
}

export function isBlockedHostname(hostname, { allowLoopbackForTest = false } = {}) {
  const h = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;
  if (allowLoopbackForTest && (h === "localhost" || h === "127.0.0.1" || h === "::1")) {
    return false;
  }
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "metadata" ||
    h === "metadata.google.internal" ||
    h === "metadata.azure.com"
  ) {
    return true;
  }
  return false;
}

/**
 * Validates URL syntax, scheme, hostname, literal IP, and DNS-resolved IP addresses.
 */
export async function assertSafeUrl(
  rawUrl,
  {
    allowLoopbackForTest = false,
    skipDnsLookup = false,
    lookupImpl = (host) => dns.lookup(host, { all: true, verbatim: true }),
  } = {},
) {
  const parsed = normalizeTargetOrigin(rawUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "");

  if (isBlockedHostname(host, { allowLoopbackForTest })) {
    throw new SsrfError("SSRF_BLOCKED", `Blocked hostname: ${host}`);
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host, { allowLoopbackForTest })) {
      throw new SsrfError("SSRF_BLOCKED", `Blocked private/reserved IP: ${host}`);
    }
    return parsed;
  }

  if (!skipDnsLookup) {
    let records;
    try {
      records = await lookupImpl(host);
    } catch {
      throw new SsrfError("DNS_FAILED", `Unable to resolve host: ${host}`);
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new SsrfError("DNS_FAILED", `No DNS records returned for ${host}`);
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address, { allowLoopbackForTest })) {
        throw new SsrfError(
          "SSRF_BLOCKED",
          `Host ${host} resolved to blocked private/reserved IP ${rec.address}`,
        );
      }
    }
  }

  return parsed;
}

/**
 * Safe fetch with AbortController timeout, manual redirect validation (prevents 302 SSRF),
 * and bounded body read (1 MB max).
 */
export async function safeFetchText(
  rawUrl,
  {
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    allowLoopbackForTest = false,
    skipDnsLookup = false,
    lookupImpl = undefined,
    headers = {},
    maxRedirects = MAX_REDIRECTS,
    maxBytes = MAX_RESPONSE_BYTES,
  } = {},
) {
  let currentUrl = rawUrl;
  let hops = 0;

  while (hops <= maxRedirects) {
    const safeUrl = await assertSafeUrl(currentUrl, {
      allowLoopbackForTest,
      skipDnsLookup,
      ...(lookupImpl ? { lookupImpl } : {}),
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(safeUrl.href, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "apify-mcp-ai-readiness-auditor/1.0 (+https://github.com/AideaFuture)",
          Accept: "text/plain, text/html, application/json, application/xml, text/xml;q=0.9, */*;q=0.5",
          ...headers,
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err?.name === "AbortError") {
        return { ok: false, status: 0, url: safeUrl.href, contentType: "", text: "", bytes: 0, error: "TIMEOUT" };
      }
      throw err;
    }

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      clearTimeout(timer);
      const location = res.headers?.get?.("location");
      if (!location) {
        return { ok: false, status: res.status, url: safeUrl.href, contentType: "", text: "", bytes: 0, error: "BAD_REDIRECT" };
      }
      currentUrl = new URL(location, safeUrl.href).href;
      hops += 1;
      continue;
    }

    try {
      const text = await res.text();
      const rawBytes = Buffer.byteLength(text, "utf8");
      const bounded = rawBytes > maxBytes ? text.slice(0, maxBytes) : text;
      const contentType = String(res.headers?.get?.("content-type") || "").toLowerCase();
      return {
        ok: res.status >= 200 && res.status < 300,
        status: res.status,
        url: safeUrl.href,
        contentType,
        text: bounded,
        bytes: rawBytes,
        error: null,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new SsrfError("TOO_MANY_REDIRECTS", `Exceeded ${maxRedirects} redirects fetching ${rawUrl}`);
}
