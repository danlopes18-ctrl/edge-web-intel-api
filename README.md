# Edge Web Intelligence API & Remote MCP Server (Cloudflare Workers + Node.js 22 · Zero npm Deps)

[![Live on MCPize](https://img.shields.io/badge/MCPize_MCP-LIVE_NOW-6366F1?style=for-the-badge)](https://mcpize.com/mcp/edge-web-intel-api)
[![Live on RapidAPI](https://img.shields.io/badge/RapidAPI-LIVE_NOW-0055DA?style=for-the-badge)](https://rapidapi.com/danlopes18ctrl/api/edge-web-intelligence-ai-agent-search-api)
[![Live on API.market](https://img.shields.io/badge/API.market-LIVE_NOW-10B981?style=for-the-badge)](https://api.market/store/danlopes18/edge-web-intel-api)
[![Zero npm Dependencies](https://img.shields.io/badge/npm_dependencies-0-38BDF8?style=for-the-badge)](https://github.com/danlopes18-ctrl/edge-web-intel-api)
[![Tests](https://img.shields.io/badge/Security_%26_x402_Tests-25%2F25_PASS-34D399?style=for-the-badge)](https://github.com/danlopes18-ctrl/edge-web-intel-api/tree/main/test)

**7 sub-second, zero-browser Web Intelligence & Cloudflare Search for Agents endpoints + native Streamable HTTP MCP Server (`/mcp`) + `x402` USDC micro-payments** — running from a single portable ESM codebase on **Cloudflare Workers** or **Node.js 22** with **0 external npm dependencies**.

> 🚀 **Use in production right now (Free Tier + Pro/Ultra/Mega):**
> - **Remote MCP Server (Claude, Cursor, Windsurf, n8n, LangGraph):** https://mcpize.com/mcp/edge-web-intel-api
> - **RapidAPI Hub (REST API):** https://rapidapi.com/danlopes18ctrl/api/edge-web-intelligence-ai-agent-search-api
> - **API.market (REST API):** https://api.market/store/danlopes18/edge-web-intel-api
> - **Live Discovery Endpoints:** `GET /health` · `GET /openapi.json` · `GET /.well-known/x402.json` · `POST /mcp` (`initialize` & `tools/list` free)

---

## 7 Production Tools / Endpoints (v1.2)

| REST Endpoint | MCP Tool (`/mcp`) | What It Does | Typical Latency |
| --- | --- | --- | --- |
| **`/v1/agent-readiness`** | `agent_readiness` | Audits `/.well-known/search` (RFC 10008 `HTTP QUERY`), `<meta name="agent:endpoint">`, `Accept: text/markdown`, `/llms.txt`, `robots.txt` AI bots, token savings & Cloudflare `$0.75/1k` overage risk (`0–100`, `A+–F`) | ~250–650ms |
| **`/v1/agent-search`** | `agent_search` | 4-Tier Cascade Discovery (`/.well-known/search` → `Accept: text/markdown` → `/llms.txt` → Edge HTML→Markdown + deterministic BM25 ranking) returning top ranked chunks + token counts | ~250–700ms |
| `/v1/audit` | `web_audit` | Detects 25+ tech stacks, grades 7 HTTP security headers (`A+`–`F`), and audits `llms.txt`, `robots.txt` AI crawlers & JSON-LD | ~250–600ms |
| `/v1/markdown` | `web_markdown` | Streams any web page to clean boilerplate-free RAG Markdown + heading outline + LLM token count | ~180–450ms |
| `/v1/github-org` | `github_org` | Extracts GitHub org velocity score, top languages, and AI/MCP/Agent adoption markers | ~300–550ms |
| `/v1/rss` | `rss_feed` | Auto-discovers RSS 2.0 / Atom / JSON Feeds from homepages or direct URLs with keyword filters | ~300–600ms |
| `/v1/b2b-contacts` | `b2b_contacts` | Multi-page crawl (`/contact`, `/about`, `/team`) extracting verified public emails (role vs personal), phones, WhatsApp/booking links & socials | ~450–900ms |

Built-in utility routes: `GET /` (API overview), `GET /health`, `GET /openapi.json` (OpenAPI 3.1), `GET /.well-known/x402.json` (`x402` USDC discovery), and `POST /mcp` (Streamable HTTP JSON-RPC 2.0, protocol `2025-06-18`).

---

## Quickstart via Remote MCP (MCPize / Claude / Cursor)

Install directly from **https://mcpize.com/mcp/edge-web-intel-api** (Free tier included: 50 calls/month, Pro 5,000 calls/month), or inspect the live Streamable HTTP schema directly:

```bash
curl -s -X POST https://edge-web-intel-api.danlopes18.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Quickstart via REST API (RapidAPI / API.market)

Get your free API key in 10 seconds on **[RapidAPI](https://rapidapi.com/danlopes18ctrl/api/edge-web-intelligence-ai-agent-search-api)** or **[API.market](https://api.market/store/danlopes18/edge-web-intel-api)**:

### cURL (RAG Markdown Extractor)
```bash
curl -G "https://prod.api.market/v1/danlopes18/edge-web-intel-api/v1/markdown" \
  --data-urlencode "url=https://stripe.com/docs" \
  -H "x-magicapi-key: YOUR_APIMARKET_KEY"
```

### JavaScript / Node.js 22 (Website AI-Readiness & Security Audit)
```js
const res = await fetch(
  "https://prod.api.market/v1/danlopes18/edge-web-intel-api/v1/audit?url=https://cloudflare.com",
  { headers: { "x-magicapi-key": process.env.APIMARKET_KEY } }
);
const audit = await res.json();
console.log(audit.security.grade, audit.aiReadiness.hasLlmsTxt, audit.techStack);
```

### Python (B2B Company Contact & Social Enrichment)
```python
import os, requests

r = requests.get(
    "https://prod.api.market/v1/danlopes18/edge-web-intel-api/v1/b2b-contacts",
    params={"url": "https://stripe.com"},
    headers={"x-magicapi-key": os.environ["APIMARKET_KEY"]},
    timeout=15,
)
print(r.json()["contacts"])
```

---

## Security Built-In (Zero npm Packages)
- **SSRF Shield (`src/ssrf.mjs`):** blocks `localhost`, `127.0.0.1`, AWS/GCP/Azure metadata (`169.254.169.254`), RFC1918, CGNAT, IPv6 loopback/ULA, obfuscated decimal/hex IPs, and re-validates every redirect hop (`400 Bad Request`).
- **Fail-Closed Auth & Honest Upstream Errors:** constant-time key verification (`401`), unreachable hosts return `502` (never fake `200`), missing pages return `404`, and non-feed RSS endpoints return `422`.

## Self-Hosting (Node.js 22 or Cloudflare Workers — Zero `npm install`)

```bash
git clone https://github.com/danlopes18-ctrl/edge-web-intel-api
cd edge-web-intel-api
npm test     # Runs live QA & security assertions
npm start    # Starts server on http://localhost:8787
```

```bash
npx wrangler login
npx wrangler secret put RAPIDAPI_PROXY_SECRET
npx wrangler deploy
```

---

### Related Production Tools & Custom Engineering Services
- **Remote MCP Server (MCPize):** https://mcpize.com/mcp/edge-web-intel-api
- **RapidAPI Hub (Free + Pro/Ultra/Mega):** https://rapidapi.com/danlopes18ctrl/api/edge-web-intelligence-ai-agent-search-api
- **API.market (Free + Pro/Ultra/Mega):** https://api.market/store/danlopes18/edge-web-intel-api
- **Interactive AI DevTools Storefront & Free MIT Kits:** https://danlopes18-ctrl.github.io/
- **All 10 Apify Store Pay-per-Event Actors:** https://apify.com/danlopes18
- **Complete AI Engineering Stack (15 MCPs + 10 Guardrails + 25 n8n Workflows):** https://danlopes3.gumroad.com/l/complete-ai-engineering-stack
- **Need a Custom Edge API, Scraper, MCP Server, or n8n AI Workflow?** [Upwork Project Catalog](https://www.upwork.com/services/product/2125554456380990351) · [Fiverr (`@danlopes18`)](https://www.fiverr.com/danlopes18)
