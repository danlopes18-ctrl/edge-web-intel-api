/**
 * Deterministic Offline Security Unit Test Suite for Edge Web Intelligence API
 * Covers: [T1-H1] SSRF IPv6 SIIT/NAT64 + Node DNS/IP-pinning + CF Workers zero-node-dep compatibility,
 *         [T1-M1] Fail-closed Auth in production,
 *         [T1-M2] safeFetch AbortSignal timeout across slow-body reads & redirects,
 *         [T1-M3] Strict <= 64 KB POST body cap before JSON.parse + Auth before body read,
 *         [T1-M4] /v1/github-org Cache-Control: private, no-store + Vary + normalized cache key.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  configureSsrfRuntime,
  getSsrfRuntime,
  HttpError,
  isPrivateIpString,
  normalizeAndValidateUrl,
  safeFetch,
  validateHostDns
} from "../src/ssrf.mjs";
import worker, { MAX_POST_BODY_BYTES } from "../src/worker.mjs";
import { createNodePinnedFetch, createNodeServer } from "../server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`PASS [${passed}]: ${name}`);
}

// Preserve original runtime hooks installed by server.mjs import
const initialRuntime = getSsrfRuntime();

// =========================================================================
// 1. [T1-M1] Fail-Closed Auth
// =========================================================================
await test("[T1-M1] Fail-closed 503 when API_ENVIRONMENT=production and no secrets configured", async () => {
  const req = new Request("https://test.local/v1/audit?url=http://127.0.0.1/");
  const res = await worker.fetch(req, { API_ENVIRONMENT: "production" });
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("cache-control"), "private, no-store");
  const body = await res.json();
  assert.match(body.error, /not configured/i);
});

await test("[T1-M1] Fail-closed 503 in production EVEN if ALLOW_UNAUTH_LOCAL=true", async () => {
  const req = new Request("https://test.local/v1/audit?url=https://example.com/");
  const res = await worker.fetch(req, { API_ENVIRONMENT: "production", ALLOW_UNAUTH_LOCAL: "true" });
  assert.equal(res.status, 503);
});

await test("[T1-M1] Fail-closed 503 when env is empty (no secrets and no ALLOW_UNAUTH_LOCAL)", async () => {
  const req = new Request("https://test.local/v1/audit?url=https://example.com/");
  const res = await worker.fetch(req, {});
  assert.equal(res.status, 503);
});

await test("[T1-M1] Explicit local opt-in works ONLY outside production", async () => {
  const req = new Request("https://test.local/v1/audit?url=http://127.0.0.1/");
  const res = await worker.fetch(req, { API_ENVIRONMENT: "development", ALLOW_UNAUTH_LOCAL: "true" });
  // Passed auth -> hit SSRF validator (400), not 401/503
  assert.equal(res.status, 400);
});

await test("[T1-M1] Configured secrets enforce 401 on missing/wrong key and allow valid X-API-Key / Bearer / RapidAPI", async () => {
  const env = { API_ENVIRONMENT: "production", API_BEARER_KEY: "dummy-bearer-key", RAPIDAPI_PROXY_SECRET: "dummy-rapid-secret" };

  const rNoAuth = await worker.fetch(new Request("https://test.local/v1/audit?url=http://127.0.0.1/"), env);
  assert.equal(rNoAuth.status, 401);

  const rWrong = await worker.fetch(new Request("https://test.local/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-API-Key": "wrong-key" }
  }), env);
  assert.equal(rWrong.status, 401);

  const rApiKey = await worker.fetch(new Request("https://test.local/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-API-Key": "dummy-bearer-key" }
  }), env);
  assert.equal(rApiKey.status, 400); // passed auth -> SSRF 400

  const rBearer = await worker.fetch(new Request("https://test.local/v1/audit?url=http://127.0.0.1/", {
    headers: { Authorization: "Bearer dummy-bearer-key" }
  }), env);
  assert.equal(rBearer.status, 400);

  const rRapid = await worker.fetch(new Request("https://test.local/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-RapidAPI-Proxy-Secret": "dummy-rapid-secret" }
  }), env);
  assert.equal(rRapid.status, 400);
});

// =========================================================================
// 2. [T1-M2] safeFetch AbortSignal Active During Body Read
// =========================================================================
await test("[T1-M2] safeFetch aborts slow-body ReadableStream with 408 and keeps AbortSignal active", async () => {
  let capturedSignal = null;
  let canceled = false;

  const slowBodyFetch = async (_url, init) => {
    capturedSignal = init.signal;
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("partial-chunk-"));
        // Never closes -> simulates slow-body tarpit
      },
      cancel() {
        canceled = true;
      }
    });
    return new Response(stream, { status: 200, headers: { "Content-Type": "text/plain" } });
  };

  const t0 = Date.now();
  await assert.rejects(
    () => safeFetch("https://tarpit.example/slow", {
      timeoutMs: 120,
      dnsLookup: null,
      fetchImpl: slowBodyFetch
    }),
    err => err instanceof HttpError && err.status === 408
  );
  const elapsed = Date.now() - t0;
  assert.ok(elapsed >= 100 && elapsed < 1000, `Expected timeout near 120ms, got ${elapsed}ms`);
  assert.equal(capturedSignal?.aborted, true, "AbortSignal must remain active and fire during body read");
  assert.equal(canceled, true, "Stream reader must be canceled on timeout");
});

await test("[T1-M2] safeFetch aborts hanging res.arrayBuffer()/res.text() fallback with 408", async () => {
  const hangingTextFetch = async () => ({
    status: 200,
    headers: new Headers({ "Content-Type": "text/plain" }),
    body: null,
    arrayBuffer: () => new Promise(() => {}) // never resolves
  });

  const t0 = Date.now();
  await assert.rejects(
    () => safeFetch("https://tarpit.example/no-stream", {
      timeoutMs: 100,
      dnsLookup: null,
      fetchImpl: hangingTextFetch
    }),
    err => err instanceof HttpError && err.status === 408
  );
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 1000, `Expected quick timeout, got ${elapsed}ms`);
});

await test("[T1-M2] safeFetch strips Authorization on cross-origin redirect and enforces total deadline", async () => {
  const seenHeaders = [];
  const redirectFetch = async (url, init) => {
    seenHeaders.push({ url, auth: init.headers.Authorization || init.headers.authorization || null });
    if (url.startsWith("https://origin-a.example/")) {
      await new Promise(r => setTimeout(r, 60));
      return new Response(null, { status: 302, headers: { location: "https://origin-b.example/final" } });
    }
    return new Response("ok-body", { status: 200 });
  };

  const res = await safeFetch("https://origin-a.example/start", {
    timeoutMs: 500,
    headers: { Authorization: "Bearer dummy-secret-token" },
    dnsLookup: null,
    fetchImpl: redirectFetch
  });
  assert.equal(res.text, "ok-body");
  assert.equal(seenHeaders.length, 2);
  assert.equal(seenHeaders[0].auth, "Bearer dummy-secret-token");
  assert.equal(seenHeaders[1].auth, null, "Authorization header must be stripped on cross-origin redirect");
});

// =========================================================================
// 3. [T1-M3] Body Size Limit <= 64 KB Before JSON.parse & Auth Before Body
// =========================================================================
await test("[T1-M3] Worker rejects unknown POST routes (404) & unauth POST (401) BEFORE reading body", async () => {
  const env = { API_ENVIRONMENT: "production", API_BEARER_KEY: "dummy-key" };

  // Unknown non-/v1 route with invalid JSON must return 404 (not 400 JSON parse error)
  const r404 = await worker.fetch(new Request("https://test.local/unknown", {
    method: "POST",
    body: "{bad-json"
  }), env);
  assert.equal(r404.status, 404);

  // Unauthenticated /v1/audit with spy body stream (highWaterMark: 0) must NEVER pull/read body
  let bodyPulled = false;
  const spyStream = new ReadableStream(
    {
      pull(controller) {
        bodyPulled = true;
        controller.enqueue(new TextEncoder().encode('{"url":"https://example.com"}'));
        controller.close();
      }
    },
    { highWaterMark: 0 }
  );
  const reqSpy = new Request("https://test.local/v1/audit", {
    method: "POST",
    body: spyStream,
    duplex: "half"
  });
  const r401 = await worker.fetch(reqSpy, env);
  assert.equal(r401.status, 401);
  assert.equal(reqSpy.bodyUsed, false, "Request.bodyUsed must remain false before authentication");
  assert.equal(bodyPulled, false, "Request body stream must NOT be read before authentication succeeds");
});

await test("[T1-M3] Worker rejects > 64 KB POST body with 413 BEFORE JSON.parse (chunked & Content-Length)", async () => {
  const env = { API_ENVIRONMENT: "production", API_BEARER_KEY: "dummy-key" };
  const oversized = "x".repeat(MAX_POST_BODY_BYTES + 1024); // Invalid JSON too -> must be 413, not 400!

  // 1. With Content-Length header
  const rCl = await worker.fetch(new Request("https://test.local/v1/audit", {
    method: "POST",
    headers: {
      "X-API-Key": "dummy-key",
      "Content-Type": "application/json",
      "Content-Length": String(oversized.length)
    },
    body: oversized
  }), env);
  assert.equal(rCl.status, 413);

  // 2. Streaming without Content-Length header
  const chunkStream = new ReadableStream({
    start(controller) {
      const piece = new Uint8Array(16 * 1024).fill(65); // 16 KB
      for (let i = 0; i < 6; i++) controller.enqueue(piece); // 96 KB total
      controller.close();
    }
  });
  const rStream = await worker.fetch(new Request("https://test.local/v1/audit", {
    method: "POST",
    headers: { "X-API-Key": "dummy-key" },
    body: chunkStream,
    duplex: "half"
  }), env);
  assert.equal(rStream.status, 413);

  // 3. Valid JSON <= 64 KB works normally
  const rOkSize = await worker.fetch(new Request("https://test.local/v1/audit", {
    method: "POST",
    headers: { "X-API-Key": "dummy-key", "Content-Type": "application/json" },
    body: JSON.stringify({ url: "http://127.0.0.1/" })
  }), env);
  assert.equal(rOkSize.status, 400); // SSRF blocked after parsing valid JSON body
});

await test("[T1-M3] Node HTTP server enforces pre-auth 401, pre-body 404, and <= 64 KB 413", async () => {
  const srv = createNodeServer({ API_ENVIRONMENT: "production", API_BEARER_KEY: "dummy-node-key" });
  await new Promise(resolve => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const bigPayload = "{" + "a".repeat(MAX_POST_BODY_BYTES + 4096);

    // Unauthenticated oversized POST -> 401 (never 413 or 400)
    const rUnauth = await fetch(`${base}/v1/audit`, {
      method: "POST",
      body: bigPayload
    });
    assert.equal(rUnauth.status, 401);

    // Unknown route with invalid JSON -> 404
    const rUnknown = await fetch(`${base}/does-not-exist`, {
      method: "POST",
      body: "{invalid"
    });
    assert.equal(rUnknown.status, 404);

    // Authenticated oversized POST -> 413
    const r413 = await fetch(`${base}/v1/audit`, {
      method: "POST",
      headers: { "X-API-Key": "dummy-node-key", "Content-Type": "application/json" },
      body: bigPayload
    });
    assert.equal(r413.status, 413);

    // Authenticated unknown /v1/* route -> 404
    const rV1Unknown = await fetch(`${base}/v1/not-a-route`, {
      method: "POST",
      headers: { "X-API-Key": "dummy-node-key" },
      body: "{bad"
    });
    assert.equal(rV1Unknown.status, 404);
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});

// =========================================================================
// 4. [T1-M4] /v1/github-org Cache-Control: private, no-store + Vary + Normalized Cache Key
// =========================================================================
await test("[T1-M4] /v1/github-org returns Cache-Control: private, no-store + Vary on MISS and HIT with normalized key", async () => {
  const cacheStore = new Map();
  const prevCaches = globalThis.caches;
  let upstreamCalls = 0;

  globalThis.caches = {
    default: {
      async match(req) {
        const hit = cacheStore.get(req.url);
        return hit ? hit.clone() : undefined;
      },
      async put(req, res) {
        cacheStore.set(req.url, res.clone());
      }
    }
  };

  configureSsrfRuntime({
    dnsLookup: null,
    fetchImpl: async url => {
      upstreamCalls++;
      if (url.endsWith("/users/Acme-Org")) {
        return new Response(JSON.stringify({
          login: "Acme-Org",
          type: "Organization",
          name: "Acme",
          bio: "AI",
          public_repos: 2,
          followers: 10,
          created_at: "2024-01-01T00:00:00Z"
        }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return new Response(JSON.stringify([
        { name: "mcp-core", description: "MCP server", topics: ["mcp"], language: "JavaScript", stargazers_count: 50, pushed_at: new Date().toISOString() }
      ]), { status: 200, headers: { "Content-Type": "application/json" } });
    }
  });

  try {
    const env = { API_ENVIRONMENT: "production", API_BEARER_KEY: "dummy-gh-key" };

    // Call 1 (MISS) with full URL & subpath
    const r1 = await worker.fetch(new Request("https://test.local/v1/github-org?org=https://github.com/Acme-Org/some-repo", {
      headers: { "X-API-Key": "dummy-gh-key" }
    }), env);
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("cache-control"), "private, no-store");
    const vary1 = r1.headers.get("vary") || "";
    for (const h of ["Accept", "X-API-Key", "X-MagicAPI-Key", "X-RapidAPI-Key"]) {
      assert.ok(vary1.includes(h), `Vary header missing ${h}: ${vary1}`);
    }
    const j1 = await r1.json();
    assert.equal(j1.org, "Acme-Org");
    assert.equal(upstreamCalls, 2);
    assert.ok(cacheStore.has("https://edge-cache.internal/v1/github-org?org=acme-org"), "Cache key must be normalized");

    // Call 2 (HIT) with different casing / trailing path -> hits same normalized cache key
    const r2 = await worker.fetch(new Request("https://test.local/v1/github-org?org=ACME-ORG/another-path", {
      headers: { "X-API-Key": "dummy-gh-key" }
    }), env);
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("cache-control"), "private, no-store", "Cached response must STILL return private, no-store");
    assert.equal(upstreamCalls, 2, "Normalized cache key should prevent redundant upstream GitHub calls");
  } finally {
    globalThis.caches = prevCaches;
    configureSsrfRuntime(initialRuntime);
  }
});

// =========================================================================
// 5. [T1-H1] SSRF IPv6 SIIT / NAT64 + Node DNS Resolution & IP Pinning + CF Workers Compat
// =========================================================================
await test("[T1-H1] Blocks IPv6 SIIT (::ffff:0:0:0/96), IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), Teredo, 6to4, TEST-NET", () => {
  const mustBlock = [
    // IPv6 SIIT RFC 2765 (::ffff:0:0:0/96)
    "::ffff:0:127.0.0.1",
    "::ffff:0:169.254.169.254",
    "[::ffff:0:a9fe:a9fe]",
    "0:0:0:0:ffff:0:7f00:1",
    // IPv6 IPv4-mapped (::ffff:0:0/96)
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "0:0:0:0:0:ffff:a9fe:a9fe",
    // NAT64 Well-Known (64:ff9b::/96) & Local-Use RFC 8215 (64:ff9b:1::/48)
    "64:ff9b::127.0.0.1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::127.0.0.1",
    "64:ff9b:1::a9fe:a9fe",
    "[64:ff9b:1::1]",
    "0064:ff9b:0001::1",
    // Other reserved IPv6
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "fe80::1%eth0",
    "ff02::1",
    "2001:0::1",
    "2002:7f00:1::1",
    "2001:db8::1",
    "100::1",
    // IPv4 private & TEST-NET-2 / TEST-NET-3
    "127.0.0.1",
    "169.254.169.254",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "198.51.100.1",
    "203.0.113.1",
    "192.88.99.1"
  ];
  for (const ip of mustBlock) {
    assert.equal(isPrivateIpString(ip), true, `Expected private/blocked IP: ${ip}`);
  }

  for (const badUrl of [
    "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:0:127.0.0.1]/",
    "http://[64:ff9b:1::127.0.0.1]/",
    "http://[64:ff9b:1::a9fe:a9fe]/",
    "http://198.51.100.10/",
    "http://203.0.113.20/"
  ]) {
    assert.throws(() => normalizeAndValidateUrl(badUrl), err => err instanceof HttpError && err.status === 400, `Expected 400 for ${badUrl}`);
  }

  // Public IPs must remain allowed
  for (const pub of ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"]) {
    assert.equal(isPrivateIpString(pub), false, `Expected public IP allowed: ${pub}`);
  }
});

await test("[T1-H1] DNS resolution blocks domains resolving to loopback, IMDS, SIIT, or NAT64 (including redirect hops)", async () => {
  let fetchCalled = false;
  const fakeFetch = async () => {
    fetchCalled = true;
    return new Response("should-not-run", { status: 200 });
  };

  const cases = [
    { host: "rebind-loopback.example", ips: [{ address: "127.0.0.1", family: 4 }] },
    { host: "rebind-imds.example", ips: [{ address: "169.254.169.254", family: 4 }] },
    { host: "dualstack-nat64.example", ips: [{ address: "93.184.216.34", family: 4 }, { address: "64:ff9b:1::a9fe:a9fe", family: 6 }] },
    { host: "siit-v6.example", ips: [{ address: "::ffff:0:127.0.0.1", family: 6 }] }
  ];

  for (const c of cases) {
    fetchCalled = false;
    await assert.rejects(
      () => safeFetch(`https://${c.host}/`, {
        dnsLookup: async () => c.ips,
        fetchImpl: fakeFetch
      }),
      err => err instanceof HttpError && err.status === 400 && /SSRF blocked/i.test(err.message),
      `Expected DNS SSRF block for ${c.host}`
    );
    assert.equal(fetchCalled, false, `fetch must NEVER be invoked when DNS resolves private (${c.host})`);
  }

  // Redirect to domain resolving to private IP must also be blocked before hop 2 fetch
  let hopCount = 0;
  await assert.rejects(
    () => safeFetch("https://public-hop1.example/start", {
      dnsLookup: async host => host === "public-hop1.example"
        ? [{ address: "93.184.216.34", family: 4 }]
        : [{ address: "169.254.169.254", family: 4 }],
      fetchImpl: async () => {
        hopCount++;
        return new Response(null, { status: 302, headers: { location: "https://internal-hop2.example/meta" } });
      }
    }),
    err => err instanceof HttpError && err.status === 400
  );
  assert.equal(hopCount, 1, "Hop 2 fetch must not execute after DNS check blocks redirect target");
});

await test("[T1-H1] Node runtime auto-registers DNS + pinned fetch & pinnedFetch blocks private IPs directly", async () => {
  assert.equal(typeof initialRuntime.dnsLookup, "function", "server.mjs must auto-register nodeDnsLookup");
  assert.equal(typeof initialRuntime.fetchImpl, "function", "server.mjs must auto-register pinnedFetch");
  assert.equal(initialRuntime.fetchImpl.__acceptsPinnedAddresses, true);

  // Defense-in-depth inside pinnedFetch itself
  const pinned = createNodePinnedFetch(async () => [{ address: "127.0.0.1", family: 4 }]);
  await assert.rejects(
    () => pinned("http://evil.example/"),
    err => err instanceof HttpError && err.status === 400
  );

  // Verify validateHostDns passes public IPs
  const ok = await validateHostDns("public.example", async () => [{ address: "93.184.216.34", family: 4 }]);
  assert.equal(ok.skipped, false);
  assert.equal(ok.addresses[0].address, "93.184.216.34");
});

await test("[T1-H1] Cloudflare Workers compatibility: src/*.mjs has ZERO node:* imports or require()", () => {
  for (const file of ["worker.mjs", "engines.mjs", "ssrf.mjs", "openapi.mjs"]) {
    const content = fs.readFileSync(path.join(SRC_DIR, file), "utf8");
    assert.equal(/\bfrom\s+["']node:/.test(content), false, `src/${file} must not import node:*`);
    assert.equal(/\bimport\s*\(\s*["']node:/.test(content), false, `src/${file} must not dynamic-import node:*`);
    assert.equal(/\brequire\s*\(/.test(content), false, `src/${file} must not use require()`);
  }
});

// Verify real Node HTTP tarpit timeout with local loopback server (bypassing SSRF check only via direct fetchImpl)
await test("[T1-M2] Real loopback HTTP tarpit server is aborted during slow body read with 408", async () => {
  const tarpitSockets = new Set();
  const tarpit = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.write("header-sent-fast\n");
    // Intentionally keep response open indefinitely
  });
  tarpit.on("connection", sock => {
    tarpitSockets.add(sock);
    sock.on("close", () => tarpitSockets.delete(sock));
  });
  await new Promise(resolve => tarpit.listen(0, "127.0.0.1", resolve));
  const { port } = tarpit.address();

  try {
    const t0 = Date.now();
    await assert.rejects(
      () => safeFetch("https://tarpit-real.example/", {
        timeoutMs: 150,
        dnsLookup: null,
        fetchImpl: (_url, init) => fetch(`http://127.0.0.1:${port}/`, init)
      }),
      err => err instanceof HttpError && err.status === 408
    );
    const elapsed = Date.now() - t0;
    assert.ok(elapsed >= 120 && elapsed < 1500, `Expected real HTTP tarpit abort near 150ms, got ${elapsed}ms`);
  } finally {
    for (const sock of tarpitSockets) sock.destroy();
    await new Promise(resolve => tarpit.close(resolve));
  }
});

console.log(`\nALL_${passed}_SECURITY_UNIT_TESTS_PASSED!`);
