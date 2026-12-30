/**
 * Portable SSRF Shield + Safe Fetch (Works on both Cloudflare Workers & Node.js 22)
 * Blocks localhost, private IPv4 (RFC1918, link-local 169.254.169.254, CGNAT), IPv6 loopback/ULA/mapped,
 * non-HTTP(S) protocols, decimal/hex/octal IP obfuscations, embedded credentials, and unsafe redirect hops.
 */

const BLOCKED_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "169.254.169.254",
  "0.0.0.0"
]);

const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST", "QUERY"]);
const SENSITIVE_REDIRECT_HEADERS = new Set(["authorization", "cookie", "x-api-key"]);

let runtimeDnsResolver = null;
let runtimeFetchImpl = null;

/**
 * Configures optional runtime-specific DNS lookup and pinned fetch hooks (e.g. Node.js server.mjs)
 * while keeping src/ssrf.mjs 100% Web-Standard and zero-dependency for Cloudflare Workers.
 */
export function configureSsrfRuntime({ dnsLookup, fetchImpl } = {}) {
  if (dnsLookup !== undefined) runtimeDnsResolver = dnsLookup;
  if (fetchImpl !== undefined) runtimeFetchImpl = fetchImpl;
}

export function getSsrfRuntime() {
  return { dnsLookup: runtimeDnsResolver, fetchImpl: runtimeFetchImpl };
}

function parseStrictIpv4Octets(addr) {
  const segs = addr.split(".");
  if (segs.length !== 4) return null;
  const nums = [];
  for (const s of segs) {
    if (!/^\d{1,3}$/.test(s) || (s.length > 1 && s.startsWith("0"))) return null;
    const n = Number(s);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isPrivateIpv4Octets(a, b, c) {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata / link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 Relay Anycast
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function parseIpv6Groups(raw) {
  let addr = raw.split("%")[0].toLowerCase();
  if (!addr) return null;

  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1, ::ffff:0:169.254.169.254, 64:ff9b:1::127.0.0.1)
  if (addr.includes(".")) {
    const lastColon = addr.lastIndexOf(":");
    if (lastColon === -1) return null;
    const octets = parseStrictIpv4Octets(addr.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = addr.split("::");
  if (parts.length > 2) return null;

  let groups;
  if (parts.length === 2) {
    const left = parts[0] ? parts[0].split(":") : [];
    const right = parts[1] ? parts[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = addr.split(":");
    if (groups.length !== 8) return null;
  }

  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

export function isPrivateIpv6(addr) {
  const groups = parseIpv6Groups(String(addr || "").replace(/^\[|\]$/g, "").trim());
  if (!groups) return true; // Fail-closed on malformed IPv6
  const [g0, g1, g2, g3, g4, g5] = groups;

  // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true;
  // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
  // 64:ff9b::/96 (RFC 6052 Well-Known NAT64)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
  // 64:ff9b:1::/48 (RFC 8215 Local-Use NAT64)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
  // 100::/64 (RFC 6666 Discard-Only)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  // 2001:0000::/32 (Teredo)
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // 2001:0002::/48 (Benchmarking)
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true;
  // 2001:db8::/32 (Documentation)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // 2002::/16 (6to4 — can encapsulate private IPv4)
  if (g0 === 0x2002) return true;
  // fc00::/7 (Unique Local Address)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-Local)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Deprecated Site-Local)
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((g0 & 0xff00) === 0xff00) return true;

  return false;
}

export function isPrivateIpString(host) {
  const clean = String(host || "").replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!clean) return true;
  if (BLOCKED_HOSTS.has(clean) || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost")) {
    return true;
  }

  // Pure integer / hex / octal IPv4 bypass attempts (e.g. 2130706433, 0x7f000001, 017700000001)
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(clean)) return true;

  // Shorthand dotted-numeric IPv4 bypass attempts (e.g. 127.1, 127.0.1, 0177.0.0.1, 0x7f.0.0.1)
  if (/^(?:(?:0x[0-9a-f]+|\d+)\.){1,3}(?:0x[0-9a-f]+|\d+)$/i.test(clean)) {
    const octets = parseStrictIpv4Octets(clean);
    if (!octets) return true;
    return isPrivateIpv4Octets(octets[0], octets[1], octets[2]);
  }

  // IPv6 private / loopback / ULA / link-local / multicast / mapped / SIIT / NAT64 / Teredo / 6to4
  if (clean.includes(":")) {
    return isPrivateIpv6(clean);
  }
  return false;
}

export class HttpError extends Error {
  constructor(message, status = 422, upstreamStatus = null) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    if (upstreamStatus !== null) this.upstreamStatus = upstreamStatus;
  }
}

export function normalizeAndValidateUrl(rawUrl) {
  let str = String(rawUrl || "").trim();
  if (!str) throw new HttpError("Missing required 'url' parameter.", 400);
  if (/\s/.test(str)) throw new HttpError("Invalid URL: whitespace is not allowed.", 400);

  // Only prepend https:// when no explicit URI scheme is present,
  // so non-HTTP schemes (file:, ftp:, gopher:, javascript:, data:) are blocked cleanly.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(str)) {
    str = "https://" + str;
  }

  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    throw new HttpError("Invalid URL format.", 400);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new HttpError(`SSRF blocked: unsupported protocol (${parsed.protocol})`, 400);
  }
  if (parsed.username || parsed.password) {
    throw new HttpError("SSRF blocked: URLs with embedded credentials are not allowed.", 400);
  }
  if (isPrivateIpString(parsed.hostname)) {
    throw new HttpError(`SSRF blocked: private or internal target (${parsed.hostname})`, 400);
  }
  const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "");
  if (!cleanHost.includes(".") || cleanHost.startsWith(".") || cleanHost.endsWith(".")) {
    throw new HttpError(`Invalid hostname: ${parsed.hostname}`, 400);
  }
  return parsed;
}

export function assertUpstreamOk(res) {
  const status = res?.response?.status ?? 0;
  if (status >= 200 && status < 400) return;
  if (status === 404 || status === 410) {
    throw new HttpError(`Target URL not found (upstream HTTP ${status}).`, 404, status);
  }
  if (status === 408 || status === 504) {
    throw new HttpError(`Target URL timed out (upstream HTTP ${status}).`, 408, status);
  }
  if (status === 429) {
    throw new HttpError(`Target site rate-limited the request (upstream HTTP 429).`, 429, 429);
  }
  if (status === 530 || status === 523 || status === 522 || status === 521 || status === 520) {
    throw new HttpError(`Target host could not be reached (upstream HTTP ${status}).`, 422, status);
  }
  if (status === 401 || status === 403) {
    throw new HttpError(`Target site denied automated access (upstream HTTP ${status}).`, 422, status);
  }
  throw new HttpError(`Target URL returned upstream HTTP ${status || "unknown"} and could not be processed.`, 422, status || null);
}

function raceAbort(promise, signal, timeoutMs) {
  if (!signal) return promise;
  if (signal.aborted) {
    Promise.resolve(promise).catch(() => {});
    return Promise.reject(new HttpError(`Target URL request timed out after ${timeoutMs}ms.`, 408));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      reject(new HttpError(`Target URL request timed out after ${timeoutMs}ms.`, 408));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve(promise).then(
      val => {
        signal.removeEventListener("abort", onAbort);
        resolve(val);
      },
      err => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    );
  });
}

function stripSensitiveHeaders(headersObj) {
  const out = {};
  for (const [k, v] of Object.entries(headersObj || {})) {
    if (!SENSITIVE_REDIRECT_HEADERS.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return out;
}

export async function validateHostDns(hostname, dnsLookup = runtimeDnsResolver) {
  const cleanHost = String(hostname || "").replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!cleanHost || isPrivateIpString(cleanHost)) {
    throw new HttpError(`SSRF blocked: private or internal target (${hostname})`, 400);
  }
  if (typeof dnsLookup !== "function") {
    return { skipped: true, addresses: [] };
  }

  let rawRecords;
  try {
    rawRecords = await dnsLookup(cleanHost);
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError("Target host could not be resolved.", 422);
  }

  const list = Array.isArray(rawRecords) ? rawRecords : (rawRecords ? [rawRecords] : []);
  const addresses = [];
  for (const item of list) {
    const address = typeof item === "string" ? item.trim() : String(item?.address || "").trim();
    if (!address) continue;
    const family = typeof item === "object" && item?.family ? Number(item.family) : (address.includes(":") ? 6 : 4);
    addresses.push({ address, family });
  }

  if (addresses.length === 0) {
    throw new HttpError("Target host could not be resolved.", 422);
  }

  for (const rec of addresses) {
    if (isPrivateIpString(rec.address)) {
      throw new HttpError(`SSRF blocked: DNS resolved to private or internal target (${cleanHost})`, 400);
    }
  }

  return { skipped: false, addresses };
}

export async function safeFetch(rawUrl, opts = {}) {
  const {
    method = "GET",
    timeoutMs = 10000,
    maxRedirects = 4,
    maxBytes = 2_500_000,
    headers = {},
    body = undefined,
    dnsLookup = undefined,
    fetchImpl = undefined
  } = opts;

  const upperMethod = String(method || "GET").toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    throw new HttpError(`Unsupported HTTP method: ${upperMethod}`, 400);
  }

  let current = normalizeAndValidateUrl(rawUrl);
  let activeHeaders = { ...headers };
  const effectiveDns = dnsLookup !== undefined ? dnsLookup : runtimeDnsResolver;
  const effectiveFetch = fetchImpl || runtimeFetchImpl || fetch;
  const deadline = Date.now() + timeoutMs;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new HttpError(`Target URL request timed out after ${timeoutMs}ms.`, 408);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new HttpError(`Target URL request timed out after ${timeoutMs}ms.`, 408));
    }, remainingMs);

    let reader = null;
    const onAbort = () => {
      if (reader) {
        try { reader.cancel("timeout").catch?.(() => {}); } catch {}
      }
    };
    controller.signal.addEventListener("abort", onAbort, { once: true });

    try {
      let resolvedAddresses = null;
      if (typeof effectiveDns === "function") {
        const dnsRes = await raceAbort(validateHostDns(current.hostname, effectiveDns), controller.signal, timeoutMs);
        resolvedAddresses = dnsRes.addresses;
      }

      const fetchInit = {
        method: upperMethod,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "EdgeWebIntelBot/1.1 (+https://danlopes18-ctrl.github.io/)",
          "Accept": "text/html,application/xhtml+xml,application/xml,application/json,text/plain;q=0.9,*/*;q=0.8",
          ...activeHeaders
        }
      };
      if (body !== undefined && upperMethod !== "GET" && upperMethod !== "HEAD") {
        fetchInit.body = body;
      }

      const fetchPromise = effectiveFetch.__acceptsPinnedAddresses
        ? effectiveFetch(current.toString(), fetchInit, resolvedAddresses)
        : effectiveFetch(current.toString(), fetchInit);
      const res = await raceAbort(fetchPromise, controller.signal, timeoutMs);

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        try { res.body?.cancel?.().catch?.(() => {}); } catch {}
        if (!loc) return { response: res, finalUrl: current.toString(), text: "", byteLength: 0 };
        // Re-validate every redirect target against SSRF shield
        const nextUrl = normalizeAndValidateUrl(new URL(loc, current).toString());
        if (nextUrl.origin !== current.origin) {
          activeHeaders = stripSensitiveHeaders(activeHeaders);
        }
        current = nextUrl;
        continue;
      }

      if (upperMethod === "HEAD") {
        try { res.body?.cancel?.().catch?.(() => {}); } catch {}
        return { response: res, finalUrl: current.toString(), text: "", byteLength: 0 };
      }

      reader = res.body?.getReader?.() || null;
      if (!reader) {
        if (typeof res.arrayBuffer === "function") {
          const ab = await raceAbort(res.arrayBuffer(), controller.signal, timeoutMs);
          const slice = new Uint8Array(ab, 0, Math.min(ab.byteLength, maxBytes));
          const text = new TextDecoder("utf-8", { fatal: false }).decode(slice);
          return { response: res, finalUrl: current.toString(), text, byteLength: slice.byteLength };
        }
        const text = await raceAbort(res.text(), controller.signal, timeoutMs);
        const sliced = text.slice(0, maxBytes);
        return { response: res, finalUrl: current.toString(), text: sliced, byteLength: sliced.length };
      }

      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await raceAbort(reader.read(), controller.signal, timeoutMs);
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          chunks.push(value.subarray(0, value.byteLength - (total - maxBytes)));
          try { await reader.cancel(); } catch {}
          break;
        }
        chunks.push(value);
      }
      const merged = new Uint8Array(chunks.reduce((s, c) => s + c.byteLength, 0));
      let off = 0;
      for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
      const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
      return { response: res, finalUrl: current.toString(), text, byteLength: merged.byteLength };
    } catch (err) {
      if (err instanceof HttpError) throw err;
      if (controller.signal.aborted || err?.name === "AbortError") {
        throw new HttpError(`Target URL request timed out after ${timeoutMs}ms.`, 408);
      }
      throw new HttpError("Target host could not be reached.", 422);
    } finally {
      controller.signal.removeEventListener("abort", onAbort);
      clearTimeout(timer);
    }
  }
  throw new HttpError("Target URL caused too many redirects.", 422);
}
