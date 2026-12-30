/**
 * Edge Web Intelligence API — Universal Fetch Handler (Cloudflare Workers + Node.js 22)
 * Monetization-ready for x402 (USDC autonomous agents), Remote MCP (/mcp), RapidAPI, API.market & Bearer API Keys.
 */
import {
  auditWebsite,
  crawlMarkdown,
  inspectGithubOrg,
  normalizeGithubOrg,
  parseRssFeed,
  extractB2bContacts,
  auditAgentReadiness,
  agentSearchCascade
} from "./engines.mjs";
import { HttpError } from "./ssrf.mjs";
import { buildOpenApiSpec } from "./openapi.mjs";
import {
  isX402Configured,
  verifyX402Payment,
  buildWellKnownX402Manifest,
  ROUTE_PRICING_USDC_ATOMIC
} from "./x402.mjs";

export const MAX_POST_BODY_BYTES = 64 * 1024; // 64 KB hard limit before JSON.parse

export const V1_ROUTES = new Set([
  "/v1/agent-readiness",
  "/v1/agent-search",
  "/v1/audit",
  "/v1/markdown",
  "/v1/github-org",
  "/v1/rss",
  "/v1/b2b-contacts"
]);

export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-MagicAPI-Key, X-RapidAPI-Proxy-Secret, X-RapidAPI-Key, X-RapidAPI-Host, X-PAYMENT, PAYMENT-SIGNATURE, MCP-Session-Id",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, MCP-Session-Id"
};

export const AUTH_CACHE_HEADERS = {
  "Cache-Control": "private, no-store",
  "Vary": "Accept, Authorization, X-API-Key, X-MagicAPI-Key, X-RapidAPI-Key, X-RapidAPI-Proxy-Secret, X-PAYMENT, PAYMENT-SIGNATURE"
};

export const MCP_TOOL_ROUTE_MAP = Object.freeze({
  agent_readiness: "/v1/agent-readiness",
  agent_search: "/v1/agent-search",
  web_audit: "/v1/audit",
  web_markdown: "/v1/markdown",
  github_org: "/v1/github-org",
  rss_feed: "/v1/rss",
  b2b_contacts: "/v1/b2b-contacts"
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "agent_readiness",
    description: `Audit a website for AI-agent readiness (/.well-known/search RFC 10008, Accept: text/markdown, /llms.txt, robots.txt AI bots). Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/agent-readiness"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string", description: "Public HTTPS URL to audit" } }
    }
  },
  {
    name: "agent_search",
    description: `4-tier agent-first cascade search (/.well-known/search -> text/markdown -> /llms.txt -> HTML-to-Markdown + BM25). Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/agent-search"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public target URL" },
        query: { type: "string", description: "Search query for BM25 ranking" },
        max_chunks: { type: "number", description: "Max ranked chunks to return (default 5)" },
        max_chars: { type: "number", description: "Max chars per chunk" }
      }
    }
  },
  {
    name: "web_audit",
    description: `Website tech stack, security headers, SEO, and /llms.txt audit. Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/audit"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string", description: "Public HTTPS URL to audit" } }
    }
  },
  {
    name: "web_markdown",
    description: `Zero-browser SSRF-shielded HTML-to-Markdown extractor for LLMs/RAG. Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/markdown"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string", description: "Public HTTPS URL to convert to clean Markdown" } }
    }
  },
  {
    name: "github_org",
    description: `Analyze a GitHub organization's engineering velocity, AI signals, and top repos. Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/github-org"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["org"],
      properties: { org: { type: "string", description: "GitHub org login or GitHub URL" } }
    }
  },
  {
    name: "rss_feed",
    description: `Parse and filter RSS, Atom, or JSON feeds with optional keyword match. Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/rss"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public RSS/Atom/JSON feed URL" },
        keyword: { type: "string", description: "Optional keyword filter" },
        limit: { type: "number", description: "Maximum feed items to return" }
      }
    }
  },
  {
    name: "b2b_contacts",
    description: `Multi-page B2B contact, public email, and social link extractor. Price via x402: $${ROUTE_PRICING_USDC_ATOMIC["/v1/b2b-contacts"].usd} USDC.`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string", description: "Public company website URL" } }
    }
  }
]);

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      ...CORS_HEADERS,
      ...extraHeaders
    }
  });
}

function getRequestHeader(request, name) {
  if (typeof request?.headers?.get === "function") {
    return request.headers.get(name) || "";
  }
  const raw = request?.headers?.[name.toLowerCase()];
  return Array.isArray(raw) ? (raw[0] || "") : String(raw || "");
}

function timingSafeStrEq(a, b) {
  const s1 = String(a || "");
  const s2 = String(b || "");
  if (!s1 || !s2 || s1.length !== s2.length) return false;
  let diff = 0;
  for (let i = 0; i < s1.length; i++) diff |= s1.charCodeAt(i) ^ s2.charCodeAt(i);
  return diff === 0;
}

export function checkAuth(request, env = {}) {
  const rapidSecret = String(env?.RAPIDAPI_PROXY_SECRET || "").trim();
  const apiKey = String(env?.API_BEARER_KEY || "").trim();
  const mcpizeSecret = String(env?.MCPIZE_PROXY_SECRET || "").trim();
  const isProduction = String(env?.API_ENVIRONMENT || "").trim().toLowerCase() === "production";
  const allowUnauthLocal = String(env?.ALLOW_UNAUTH_LOCAL || "").trim().toLowerCase() === "true";

  // Fail-closed: never fail-open in production or without explicit local opt-in
  if (!rapidSecret && !apiKey && !mcpizeSecret) {
    if (!isProduction && allowUnauthLocal) {
      return { ok: true, channel: "local-unauth" };
    }
    return {
      ok: false,
      status: 503,
      error: "Service unavailable: API authentication secrets are not configured."
    };
  }

  const gotRapid = getRequestHeader(request, "x-rapidapi-proxy-secret");
  const gotKey = getRequestHeader(request, "x-api-key");
  const gotAuth = getRequestHeader(request, "authorization").replace(/^Bearer\s+/i, "").trim();

  if (rapidSecret && timingSafeStrEq(gotRapid, rapidSecret)) return { ok: true, channel: "rapidapi" };
  if (apiKey && (timingSafeStrEq(gotKey, apiKey) || timingSafeStrEq(gotAuth, apiKey))) return { ok: true, channel: "direct" };
  if (mcpizeSecret && (timingSafeStrEq(gotKey, mcpizeSecret) || timingSafeStrEq(gotAuth, mcpizeSecret))) return { ok: true, channel: "mcpize" };
  return {
    ok: false,
    status: 401,
    error: "Unauthorized. Provide a valid X-RapidAPI-Proxy-Secret, X-API-Key, or Bearer token."
  };
}

async function readBoundedText(request, maxBytes = MAX_POST_BODY_BYTES) {
  const clHeader = getRequestHeader(request, "content-length").trim();
  if (clHeader) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new HttpError(`Request body exceeds ${maxBytes} byte limit.`, 413);
    }
  }

  const reader = request.body?.getReader?.();
  if (reader) {
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        throw new HttpError(`Request body exceeds ${maxBytes} byte limit.`, 413);
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(merged);
  }

  if (typeof request.arrayBuffer === "function") {
    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new HttpError(`Request body exceeds ${maxBytes} byte limit.`, 413);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(ab);
  }

  const text = await request.text();
  const byteLen = new TextEncoder().encode(text).byteLength;
  if (byteLen > maxBytes) {
    throw new HttpError(`Request body exceeds ${maxBytes} byte limit.`, 413);
  }
  return text;
}

async function readParams(request, urlObj) {
  const params = Object.create(null);
  for (const [k, v] of urlObj.searchParams.entries()) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    params[k] = v;
  }
  if (request.method === "POST") {
    const raw = (await readBoundedText(request, MAX_POST_BODY_BYTES)).trim();
    if (raw) {
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        throw new HttpError("Invalid JSON request body.", 400);
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new HttpError("Invalid JSON request body: expected a JSON object.", 400);
      }
      for (const [k, v] of Object.entries(body)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        params[k] = v;
      }
    }
  }
  return params;
}

const LANDING_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Edge Web Intelligence API v1.1 · 7 Sub-Second AI &amp; Agent Search Endpoints</title>
<style>
*{box-sizing:border-box}
body{background:#06080E;color:#F8FAFC;font-family:system-ui,-apple-system,sans-serif;max-width:880px;margin:0 auto;padding:42px 20px;line-height:1.6}
h1{font-size:32px;margin:0 0 8px;letter-spacing:-.02em}
p{color:#CBD5E1}
code{background:rgba(255,255,255,.08);padding:2px 7px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,monospace;font-size:13px;word-break:break-all}
.badge{display:inline-block;background:rgba(52,211,153,.14);color:#34D399;border:1px solid rgba(52,211,153,.35);border-radius:999px;padding:1px 9px;font-size:11px;font-weight:600;margin-left:8px;vertical-align:middle}
.card{background:#0D1220;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:16px 20px;margin:12px 0}
.card.featured{border-color:rgba(52,211,153,.35);background:linear-gradient(180deg,#0F1829,#0D1220)}
a{color:#34D399;text-decoration:none}a:hover{text-decoration:underline}
</style></head>
<body>
<h1>Edge Web Intelligence API v1.1</h1>
<p>7 zero-browser, SSRF-shielded endpoints built for AI Agents, Cloudflare Search for Agents Cascade Discovery, RAG pipelines, n8n &amp; B2B enrichment. <a href="/openapi.json">OpenAPI 3.1 Spec →</a></p>
<div class="card featured"><strong>1. Agent Readiness &amp; Cloudflare Search Auditor</strong><span class="badge">NEW</span><br><code>POST /v1/agent-readiness</code> · <code>GET /v1/agent-readiness?url=https://blog.cloudflare.com/search-for-agents/</code><br><small style="color:#94A3B8">Audits /.well-known/search (RFC 10008 HTTP QUERY), Accept: text/markdown, /llms.txt, robots.txt AI bots, token savings &amp; $0.75/1k overage risk.</small></div>
<div class="card featured"><strong>2. Agent-First Cascade Search (4-Tier Zero-Failure Retrieval)</strong><span class="badge">NEW</span><br><code>POST /v1/agent-search</code> · <code>{"url":"https://blog.cloudflare.com/search-for-agents/","query":"markdown tokens"}</code><br><small style="color:#94A3B8">Cascades /.well-known/search → Accept: text/markdown → /llms.txt → Edge HTML-to-Markdown + deterministic BM25 chunk ranking.</small></div>
<div class="card"><strong>3. Website Tech, Security &amp; llms.txt Auditor</strong><br><code>GET /v1/audit?url=https://danlopes18-ctrl.github.io/</code></div>
<div class="card"><strong>4. Fast LLM-Ready Markdown Crawler</strong><br><code>GET /v1/markdown?url=https://danlopes18-ctrl.github.io/guides/hardening-nodejs-mcp-servers.html</code></div>
<div class="card"><strong>5. GitHub Organization Velocity &amp; AI Signals</strong><br><code>GET /v1/github-org?org=danlopes18-ctrl</code></div>
<div class="card"><strong>6. RSS / Atom / JSON Feed Aggregator</strong><br><code>GET /v1/rss?url=https://hnrss.org/frontpage&amp;limit=5</code></div>
<div class="card"><strong>7. Multi-Page B2B Contact &amp; Social Extractor</strong><br><code>GET /v1/b2b-contacts?url=https://danlopes18-ctrl.github.io/</code></div>
<p style="margin-top:26px;color:#94A3B8">Built by <a href="https://danlopes18-ctrl.github.io/">Daniel Lopes · AI DevTools</a> · <a href="https://api.market/store/danlopes18/edge-web-intel-api">API.market</a> · <a href="https://apify.com/danlopes18">Apify Store</a></p>
</body></html>`;

async function dispatchV1Route(p, params, env) {
  if (p === "/v1/agent-readiness") {
    return await auditAgentReadiness(params.url);
  }
  if (p === "/v1/agent-search") {
    return await agentSearchCascade(params.url, params.query, {
      max_chunks: params.max_chunks,
      max_chars: params.max_chars
    });
  }
  if (p === "/v1/audit") {
    return await auditWebsite(params.url);
  }
  if (p === "/v1/markdown") {
    return await crawlMarkdown(params.url);
  }
  if (p === "/v1/github-org") {
    return await inspectGithubOrg(params.org || params.url, env.GITHUB_TOKEN || "");
  }
  if (p === "/v1/rss") {
    return await parseRssFeed(params.url, { keyword: params.keyword, limit: params.limit });
  }
  if (p === "/v1/b2b-contacts") {
    return await extractB2bContacts(params.url);
  }
  throw new HttpError(`Route not found: ${p}`, 404);
}

async function handleMcpRequest(request, urlObj, env) {
  if (request.method !== "POST") {
    return jsonResponse(
      { error: "Method Not Allowed. Send JSON-RPC 2.0 POST requests to /mcp.", discovery: "/.well-known/x402.json" },
      405,
      { "Cache-Control": "no-store", Allow: "POST, OPTIONS" }
    );
  }

  let rpc;
  try {
    const raw = (await readBoundedText(request, MAX_POST_BODY_BYTES)).trim();
    if (!raw) throw new HttpError("Empty JSON-RPC request body.", 400);
    rpc = JSON.parse(raw);
    if (!rpc || typeof rpc !== "object" || Array.isArray(rpc)) {
      throw new HttpError("Invalid JSON-RPC request object.", 400);
    }
  } catch (err) {
    const status = err instanceof HttpError ? err.status : 400;
    return jsonResponse(
      { jsonrpc: "2.0", id: null, error: { code: -32700, message: err?.message || "Invalid JSON-RPC payload." } },
      status,
      { "Cache-Control": "no-store" }
    );
  }

  const id = rpc.id ?? null;
  const method = String(rpc.method || "").trim();

  // Free MCP discovery methods (zero friction for Circle Agent Marketplace, Skyfire, Claude, Cursor)
  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-06-18",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "edge-web-intel-mcp", version: "1.2.0" }
      }
    }, 200, { "Cache-Control": "no-store" });
  }
  if (method === "notifications/initialized" || method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} }, 200, { "Cache-Control": "no-store" });
  }
  if (method === "tools/list") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS }
    }, 200, { "Cache-Control": "no-store" });
  }

  if (method !== "tools/call") {
    return jsonResponse(
      { jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported MCP method: ${method}` } },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  const toolName = String(rpc.params?.name || "").trim();
  const mappedRoute = MCP_TOOL_ROUTE_MAP[toolName];
  if (!mappedRoute) {
    return jsonResponse(
      { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown MCP tool: ${toolName}` } },
      200,
      AUTH_CACHE_HEADERS
    );
  }

  // Authenticate via API key OR x402 USDC payment
  let extraHeaders = { ...AUTH_CACHE_HEADERS };
  const auth = checkAuth(request, env);
  if (!auth.ok) {
    if (!isX402Configured(env)) {
      return jsonResponse({ error: auth.error }, auth.status || 401, AUTH_CACHE_HEADERS);
    }
    const publicBase = String(env?.PUBLIC_BASE_URL || "").trim() || urlObj.origin;
    const x402 = await verifyX402Payment(request, `${publicBase}/mcp`, mappedRoute, env, {
      fetchImpl: env.__X402_FETCH__ || fetch
    });
    if (!x402.ok) {
      return jsonResponse(x402.challenge.body, 402, { ...AUTH_CACHE_HEADERS, ...x402.challenge.headers });
    }
    extraHeaders = { ...AUTH_CACHE_HEADERS, ...x402.responseHeaders };
  }

  const rawArgs = rpc.params?.arguments;
  const safeArgs = Object.create(null);
  if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    for (const [k, v] of Object.entries(rawArgs)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      safeArgs[k] = v;
    }
  }

  try {
    const data = await dispatchV1Route(mappedRoute, safeArgs, env);
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        structuredContent: data,
        isError: false
      }
    }, 200, extraHeaders);
  } catch (err) {
    const isHttpErr = err instanceof HttpError || (Number.isInteger(err?.status) && err.status >= 400 && err.status <= 499);
    const rawMsg = err?.message || "Tool execution failed.";
    const msg = isHttpErr || /SSRF blocked|Missing|Invalid|Unsupported/i.test(rawMsg) ? rawMsg : "Internal processing error.";
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify({ error: msg }) }],
        isError: true
      }
    }, 200, extraHeaders);
  }
}

export default {
  async fetch(request, env = {}) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const urlObj = new URL(request.url);
    const p = urlObj.pathname.replace(/\/+$/, "") || "/";
    const publicBase = String(env?.PUBLIC_BASE_URL || "").trim() || urlObj.origin;

    if (p === "/") {
      return new Response(LANDING_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          ...CORS_HEADERS
        }
      });
    }
    if (p === "/health") {
      return jsonResponse(
        {
          ok: true,
          service: "edge-web-intel-api",
          version: "1.2.0",
          endpoints: 7,
          mcpEndpoint: "/mcp",
          x402Ready: true,
          x402Active: isX402Configured(env),
          timestamp: new Date().toISOString()
        },
        200,
        { "Cache-Control": "no-store" }
      );
    }
    if (p === "/openapi.json") {
      return jsonResponse(buildOpenApiSpec(publicBase));
    }
    if (p === "/.well-known/x402.json") {
      return jsonResponse(buildWellKnownX402Manifest(publicBase, env), 200, { "Cache-Control": "public, max-age=300" });
    }
    if (p === "/.well-known/ai-catalog.json") {
      const hostName = new URL(publicBase).hostname;
      return jsonResponse({
        specVersion: "1.0",
        host: {
          displayName: "Edge Web Intelligence API & MCP",
          identifier: `did:web:${hostName}`,
          documentationUrl: "https://github.com/danlopes18-ctrl/edge-web-intel-api"
        },
        entries: [
          {
            identifier: `urn:air:${hostName}:edge-web-intel:mcp`,
            displayName: "Edge Web Intelligence & AI Agent Search MCP",
            type: "application/mcp-server-card+json",
            url: `${publicBase}/mcp/server-card.json`,
            description: "7 sub-second, zero-browser, SSRF-shielded web intelligence tools on Cloudflare Edge: AI Agent Readiness audit, 4-tier cascade BM25 search, LLM Markdown extraction, tech/security audit, GitHub org velocity, RSS feeds & B2B contacts.",
            tags: ["web-scraping", "search", "markdown", "rag", "b2b", "github", "rss", "mcp"],
            updatedAt: "2026-12-30T00:00:00Z"
          }
        ]
      }, 200, { "Cache-Control": "public, max-age=300" });
    }
    if (p === "/mcp/server-card.json") {
      return jsonResponse({
        $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
        name: "io.github.danlopes18-ctrl/edge-web-intel-api",
        version: "1.2.0",
        title: "Edge Web Intelligence & AI Agent Search MCP",
        description: "7 zero-browser, SSRF-shielded web intelligence tools on Cloudflare Edge (Agent Readiness, Cascade Search, Markdown, Audit, GitHub Org, RSS, B2B Contacts).",
        websiteUrl: "https://mcpize.com/mcp/edge-web-intel-api",
        repositoryUrl: "https://github.com/danlopes18-ctrl/edge-web-intel-api",
        remotes: [
          {
            type: "streamable-http",
            url: `${publicBase}/mcp`,
            supportedProtocolVersions: ["2025-06-18"]
          }
        ]
      }, 200, { "Cache-Control": "public, max-age=300" });
    }
    if (p === "/mcp") {
      return await handleMcpRequest(request, urlObj, env);
    }

    // Reject unknown non-/v1/* routes immediately BEFORE reading any request body
    if (!p.startsWith("/v1/")) {
      return jsonResponse({ error: `Route not found: ${p}`, docs: "/openapi.json", x402: "/.well-known/x402.json" }, 404, { "Cache-Control": "no-store" });
    }

    // Authenticate BEFORE reading/parsing any request body (fail-closed 401/503, or x402 402 when X402_PAY_TO is configured)
    let responseHeaders = { ...AUTH_CACHE_HEADERS };
    const auth = checkAuth(request, env);
    if (!auth.ok) {
      if (!isX402Configured(env)) {
        return jsonResponse({ error: auth.error }, auth.status || 401, AUTH_CACHE_HEADERS);
      }
      if (!V1_ROUTES.has(p)) {
        return jsonResponse({ error: `Route not found: ${p}`, docs: "/openapi.json" }, 404, AUTH_CACHE_HEADERS);
      }
      const x402 = await verifyX402Payment(request, `${publicBase}${p}`, p, env, {
        fetchImpl: env.__X402_FETCH__ || fetch
      });
      if (!x402.ok) {
        return jsonResponse(x402.challenge.body, 402, { ...AUTH_CACHE_HEADERS, ...x402.challenge.headers });
      }
      responseHeaders = { ...AUTH_CACHE_HEADERS, ...x402.responseHeaders };
    }

    // Reject unknown /v1/* routes BEFORE reading any request body
    if (!V1_ROUTES.has(p)) {
      return jsonResponse({ error: `Route not found: ${p}`, docs: "/openapi.json" }, 404, responseHeaders);
    }

    try {
      const params = await readParams(request, urlObj);
      if (p === "/v1/github-org") {
        const orgParam = normalizeGithubOrg(params.org || params.url).toLowerCase();
        const edgeCache = typeof caches !== "undefined" ? caches.default : null;
        const cacheKey = edgeCache && orgParam
          ? new Request(`https://edge-cache.internal/v1/github-org?org=${encodeURIComponent(orgParam)}`)
          : null;
        if (cacheKey) {
          const cached = await edgeCache.match(cacheKey);
          if (cached) {
            const cachedBody = await cached.text();
            return new Response(cachedBody, {
              status: 200,
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                ...CORS_HEADERS,
                ...responseHeaders
              }
            });
          }
        }
        const data = await inspectGithubOrg(params.org || params.url, env.GITHUB_TOKEN || "");
        const bodyText = JSON.stringify(data, null, 2);
        if (cacheKey) {
          const internalCacheEntry = new Response(bodyText, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "public, max-age=600"
            }
          });
          try { await edgeCache.put(cacheKey, internalCacheEntry); } catch {}
        }
        return new Response(bodyText, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            ...CORS_HEADERS,
            ...responseHeaders
          }
        });
      }
      const data = await dispatchV1Route(p, params, env);
      return jsonResponse(data, 200, responseHeaders);
    } catch (err) {
      const isHttpErr = err instanceof HttpError || (Number.isInteger(err?.status) && err.status >= 400 && err.status <= 499);
      const rawMsg = err?.message || "Unexpected error";
      const status = isHttpErr
        ? (err.status || 400)
        : (/SSRF blocked|Missing|Invalid|Unsupported/i.test(rawMsg) ? 400 : 422);
      const msg = isHttpErr || status === 400 ? rawMsg : "Internal processing error.";
      const payload = { error: msg };
      if (Number.isInteger(err?.upstreamStatus)) payload.upstreamStatus = err.upstreamStatus;
      return jsonResponse(payload, status, responseHeaders);
    }
  }
};
