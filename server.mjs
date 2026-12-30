/**
 * Zero-dependency Node.js 22+ HTTP Server wrapper for Edge Web Intelligence API.
 * Runs the exact same Web Fetch handler used by Cloudflare Workers, plus
 * Node.js DNS SSRF validation with IP pinning (eliminating DNS rebinding TOCTOU)
 * and pre-auth / bounded-body request handling.
 */
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import zlib from "node:zlib";
import { configureSsrfRuntime, HttpError, isPrivateIpString, validateHostDns } from "./src/ssrf.mjs";
import worker, {
  AUTH_CACHE_HEADERS,
  checkAuth,
  CORS_HEADERS,
  MAX_POST_BODY_BYTES,
  V1_ROUTES
} from "./src/worker.mjs";

import { build402Payload, isX402Configured } from "./src/x402.mjs";

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "0.0.0.0";
const PUBLIC_ROUTES = new Set(["/", "/health", "/openapi.json", "/.well-known/x402.json", "/.well-known/ai-catalog.json", "/mcp/server-card.json", "/mcp"]);

export async function nodeDnsLookup(hostname) {
  const clean = String(hostname || "").replace(/^\[|\]$/g, "").trim();
  const records = await dns.lookup(clean, { all: true, verbatim: true });
  return records.map(r => ({ address: r.address, family: r.family }));
}

function normalizeHeadersToObject(headersInit) {
  const out = {};
  if (!headersInit) return out;
  if (typeof headersInit.forEach === "function") {
    headersInit.forEach((v, k) => { out[String(k).toLowerCase()] = String(v); });
  } else if (Array.isArray(headersInit)) {
    for (const [k, v] of headersInit) out[String(k).toLowerCase()] = String(v);
  } else {
    for (const [k, v] of Object.entries(headersInit)) {
      if (v !== undefined) out[String(k).toLowerCase()] = String(v);
    }
  }
  return out;
}

export function createNodePinnedFetch(dnsLookupFn = nodeDnsLookup) {
  async function pinnedFetch(urlStr, init = {}, resolvedAddresses = null) {
    const u = new URL(urlStr);
    const isHttps = u.protocol === "https:";
    const transport = isHttps ? https : http;
    const signal = init.signal;

    if (signal?.aborted) {
      const abortErr = new Error("The operation was aborted.");
      abortErr.name = "AbortError";
      throw abortErr;
    }

    let addresses = Array.isArray(resolvedAddresses) && resolvedAddresses.length > 0
      ? resolvedAddresses
      : (await validateHostDns(u.hostname, dnsLookupFn)).addresses;

    if (!addresses || addresses.length === 0) {
      throw new HttpError("Target host could not be resolved.", 422);
    }

    // Defense-in-depth: re-verify every pinned IP is non-private
    for (const rec of addresses) {
      if (isPrivateIpString(rec.address)) {
        throw new HttpError(`SSRF blocked: DNS resolved to private or internal target (${u.hostname})`, 400);
      }
    }

    // Prefer IPv4 entries first for dual-stack reliability while keeping all validated IPs for Happy Eyeballs
    const pinnedList = [
      ...addresses.filter(a => a.family === 4),
      ...addresses.filter(a => a.family !== 4)
    ].map(a => ({ address: a.address, family: a.family }));

    const pinnedLookup = (_hostname, opts, cb) => {
      let options = opts;
      let callback = cb;
      if (typeof options === "function") {
        callback = options;
        options = {};
      }
      if (options && options.all) {
        callback(null, pinnedList);
        return;
      }
      const reqFamily = options?.family;
      const chosen = reqFamily
        ? (pinnedList.find(a => a.family === reqFamily) || pinnedList[0])
        : pinnedList[0];
      callback(null, chosen.address, chosen.family);
    };

    const method = String(init.method || "GET").toUpperCase();
    const reqHeaders = normalizeHeadersToObject(init.headers);
    if (!reqHeaders["accept-encoding"]) {
      reqHeaders["accept-encoding"] = "gzip, deflate, br";
    }

    let bodyBuf = null;
    if (init.body !== undefined && init.body !== null && method !== "GET" && method !== "HEAD") {
      if (Buffer.isBuffer(init.body)) bodyBuf = init.body;
      else if (init.body instanceof Uint8Array) bodyBuf = Buffer.from(init.body);
      else if (typeof init.body === "string") bodyBuf = Buffer.from(init.body, "utf8");
      else bodyBuf = Buffer.from(String(init.body), "utf8");
      if (!reqHeaders["content-length"]) {
        reqHeaders["content-length"] = String(bodyBuf.byteLength);
      }
    }

    return await new Promise((resolve, reject) => {
      let settled = false;
      const fail = err => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      const reqOpts = {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port ? Number(u.port) : (isHttps ? 443 : 80),
        path: `${u.pathname}${u.search}`,
        method,
        headers: reqHeaders,
        lookup: pinnedLookup,
        autoSelectFamily: true,
        ...(isHttps ? { servername: u.hostname } : {})
      };

      const req = transport.request(reqOpts, res => {
        const status = res.statusCode || 502;
        const respHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) respHeaders.append(k, String(item));
          } else {
            respHeaders.set(k, String(v));
          }
        }

        const isBodyless = method === "HEAD" || status === 204 || status === 205 || status === 304;
        if (isBodyless) {
          res.resume();
          cleanupAbort();
          settled = true;
          resolve(new Response(null, { status, statusText: res.statusMessage || "", headers: respHeaders }));
          return;
        }

        let stream = res;
        const encoding = String(res.headers["content-encoding"] || "").trim().toLowerCase();
        if (encoding === "gzip" || encoding === "x-gzip") {
          const gunzip = zlib.createGunzip();
          res.pipe(gunzip);
          res.on("error", err => gunzip.destroy(err));
          stream = gunzip;
          respHeaders.delete("content-encoding");
          respHeaders.delete("content-length");
        } else if (encoding === "deflate") {
          const inflate = zlib.createInflate();
          res.pipe(inflate);
          res.on("error", err => inflate.destroy(err));
          stream = inflate;
          respHeaders.delete("content-encoding");
          respHeaders.delete("content-length");
        } else if (encoding === "br") {
          const brotli = zlib.createBrotliDecompress();
          res.pipe(brotli);
          res.on("error", err => brotli.destroy(err));
          stream = brotli;
          respHeaders.delete("content-encoding");
          respHeaders.delete("content-length");
        }

        const onStreamAbort = () => {
          const abortErr = new Error("The operation was aborted.");
          abortErr.name = "AbortError";
          res.destroy(abortErr);
          if (stream !== res) stream.destroy(abortErr);
          req.destroy(abortErr);
        };
        if (signal) {
          signal.addEventListener("abort", onStreamAbort, { once: true });
          const detach = () => signal.removeEventListener("abort", onStreamAbort);
          stream.once("end", detach);
          stream.once("close", detach);
          stream.once("error", detach);
        }

        cleanupAbort();
        settled = true;
        const webStream = Readable.toWeb(stream);
        resolve(new Response(webStream, { status, statusText: res.statusMessage || "", headers: respHeaders }));
      });

      const onPreResponseAbort = () => {
        const abortErr = new Error("The operation was aborted.");
        abortErr.name = "AbortError";
        req.destroy(abortErr);
        fail(abortErr);
      };
      const cleanupAbort = () => {
        if (signal) signal.removeEventListener("abort", onPreResponseAbort);
      };
      if (signal) {
        signal.addEventListener("abort", onPreResponseAbort, { once: true });
      }

      req.on("error", err => {
        cleanupAbort();
        fail(err);
      });

      if (bodyBuf) req.write(bodyBuf);
      req.end();
    });
  }

  pinnedFetch.__acceptsPinnedAddresses = true;
  return pinnedFetch;
}

function sanitizeHostHeader(rawHost, fallbackPort) {
  const h = String(rawHost || "").trim();
  if (/^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/.test(h)) {
    return h;
  }
  return `127.0.0.1:${fallbackPort}`;
}

function sendJsonError(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Connection": "close",
    ...CORS_HEADERS,
    ...extraHeaders
  });
  res.end(body);
}

// Enable Node.js DNS SSRF verification + IP pinning by default when server.mjs is loaded
const defaultPinnedFetch = createNodePinnedFetch(nodeDnsLookup);
if (String(process.env.SSRF_DISABLE_DNS_CHECK || "").trim().toLowerCase() !== "true") {
  configureSsrfRuntime({ dnsLookup: nodeDnsLookup, fetchImpl: defaultPinnedFetch });
}

export function createNodeServer(env = process.env) {
  if (String(env?.SSRF_DISABLE_DNS_CHECK || "").trim().toLowerCase() !== "true") {
    configureSsrfRuntime({ dnsLookup: nodeDnsLookup, fetchImpl: defaultPinnedFetch });
  }

  return http.createServer(async (req, res) => {
    try {
      const safeHost = sanitizeHostHeader(req.headers.host, PORT);
      let urlObj;
      try {
        urlObj = new URL(req.url || "/", `http://${safeHost}`);
      } catch {
        sendJsonError(res, 400, { error: "Malformed request URL." });
        return;
      }

      const method = String(req.method || "GET").toUpperCase();
      const pathname = urlObj.pathname.replace(/\/+$/, "") || "/";

      // Pre-body routing & authentication gates (prevents unauthenticated OOM/body buffering)
      if (method !== "OPTIONS") {
        if (pathname.startsWith("/v1/")) {
          const auth = checkAuth(req, env);
          if (!auth.ok) {
            if (!isX402Configured(env)) {
              req.resume();
              sendJsonError(res, auth.status || 401, { error: auth.error }, AUTH_CACHE_HEADERS);
              return;
            }
            if (!V1_ROUTES.has(pathname)) {
              req.resume();
              sendJsonError(res, 404, { error: `Route not found: ${pathname}`, docs: "/openapi.json" }, AUTH_CACHE_HEADERS);
              return;
            }
            const hasPayment = Boolean(req.headers["x-payment"] || req.headers["payment-signature"]);
            if (!hasPayment) {
              req.resume();
              const publicBase = String(env?.PUBLIC_BASE_URL || "").trim() || urlObj.origin;
              const challenge = build402Payload(`${publicBase}${pathname}`, pathname, env);
              sendJsonError(res, 402, challenge.body, { ...AUTH_CACHE_HEADERS, ...challenge.headers });
              return;
            }
          }
          if (!V1_ROUTES.has(pathname)) {
            req.resume();
            sendJsonError(res, 404, { error: `Route not found: ${pathname}`, docs: "/openapi.json" }, AUTH_CACHE_HEADERS);
            return;
          }
        } else if (!PUBLIC_ROUTES.has(pathname)) {
          req.resume();
          sendJsonError(res, 404, { error: `Route not found: ${pathname}`, docs: "/openapi.json" }, { "Cache-Control": "no-store" });
          return;
        }
      }

      // Enforce hard <= 64 KB POST/body cap BEFORE buffering or JSON.parse
      let body;
      if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
        const declaredLen = Number(req.headers["content-length"]);
        if (Number.isFinite(declaredLen) && declaredLen > MAX_POST_BODY_BYTES) {
          req.resume();
          sendJsonError(res, 413, { error: `Request body exceeds ${MAX_POST_BODY_BYTES} byte limit.` }, AUTH_CACHE_HEADERS);
          return;
        }
        const chunks = [];
        let totalBytes = 0;
        let tooLarge = false;
        for await (const chunk of req) {
          totalBytes += chunk.length;
          if (totalBytes > MAX_POST_BODY_BYTES) {
            tooLarge = true;
            break;
          }
          chunks.push(chunk);
        }
        if (tooLarge) {
          req.resume();
          sendJsonError(res, 413, { error: `Request body exceeds ${MAX_POST_BODY_BYTES} byte limit.` }, AUTH_CACHE_HEADERS);
          return;
        }
        if (chunks.length > 0) {
          body = Buffer.concat(chunks);
        }
      }

      const webReq = new Request(urlObj.toString(), {
        method,
        headers: req.headers,
        body
      });
      const webRes = await worker.fetch(webReq, env);
      res.writeHead(webRes.status, Object.fromEntries(webRes.headers.entries()));
      const buf = Buffer.from(await webRes.arrayBuffer());
      res.end(buf);
    } catch {
      if (!res.headersSent) {
        sendJsonError(res, 500, { error: "Internal server error." });
      } else {
        res.end();
      }
    }
  });
}

if (import.meta.url.toLowerCase() === `file:///${process.argv[1]?.replace(/\\/g, "/")}`.toLowerCase()) {
  const srv = createNodeServer();
  srv.listen(PORT, HOST, () => {
    console.log(`Edge Web Intelligence API listening on http://${HOST}:${PORT} (OpenAPI: /openapi.json)`);
  });
}
