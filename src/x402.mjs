/**
 * x402 (HTTP 402 Payment Required) Micro-Payment Engine — Zero Node Dependencies (Cloudflare Workers + Node 22+)
 *
 * Compatible with x402 v1 / Coinbase Facilitator / Circle Agent Marketplace / Skyfire:
 * - Free discovery via /.well-known/x402.json and MCP initialize + tools/list
 * - Fail-closed verification via configurable facilitator (/verify + /settle)
 * - Supports Base USDC (eip155:8453) and optional Solana USDC (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp)
 * - Strictly inactive unless X402_PAY_TO (or X402_SOLANA_PAY_TO) is configured (preserves existing 401/503 fail-closed auth!)
 */

export const X402_VERSION = 1;
export const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";
export const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_SEPOLIA_USDC_ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const SOLANA_USDC_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

export const ROUTE_PRICING_USDC_ATOMIC = Object.freeze({
  "/v1/agent-readiness": { amount: "5000", usd: "0.005", description: "Agent Readiness & Cloudflare Search Audit (SSRF-shielded)" },
  "/v1/agent-search": { amount: "5000", usd: "0.005", description: "4-Tier Agent-First Cascade Search with BM25 Ranking" },
  "/v1/audit": { amount: "5000", usd: "0.005", description: "Website Tech, Security & llms.txt Audit" },
  "/v1/markdown": { amount: "3000", usd: "0.003", description: "Zero-Browser LLM-Ready HTML to Markdown Crawl" },
  "/v1/github-org": { amount: "5000", usd: "0.005", description: "GitHub Organization Velocity & AI Signals" },
  "/v1/rss": { amount: "2000", usd: "0.002", description: "RSS / Atom / JSON Feed Aggregator" },
  "/v1/b2b-contacts": { amount: "8000", usd: "0.008", description: "Multi-Page B2B Contact & Social Extractor" },
  "/mcp": { amount: "5000", usd: "0.005", description: "Edge Web Intelligence MCP Tool Call (tools/list is free)" }
});

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64Utf8(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function isX402Configured(env = {}) {
  const enabledFlag = String(env?.X402_ENABLED ?? "true").trim().toLowerCase();
  if (enabledFlag === "false" || enabledFlag === "0") return false;
  const baseWallet = String(env?.X402_PAY_TO || "").trim();
  const solWallet = String(env?.X402_SOLANA_PAY_TO || "").trim();
  return Boolean(baseWallet || solWallet);
}

export function buildPaymentRequirements(resourceUrl, routeKey, env = {}, pricingMap = ROUTE_PRICING_USDC_ATOMIC) {
  const price = pricingMap[routeKey] || { amount: "5000", usd: "0.005", description: "API Call" };
  const baseWallet = String(env?.X402_PAY_TO || "").trim();
  const solWallet = String(env?.X402_SOLANA_PAY_TO || "").trim();
  const network = String(env?.X402_NETWORK || "base").trim().toLowerCase();
  const baseAsset = network === "base-sepolia" ? BASE_SEPOLIA_USDC_ASSET : BASE_USDC_ASSET;
  const accepts = [];

  if (baseWallet) {
    accepts.push({
      scheme: "exact",
      network,
      maxAmountRequired: price.amount,
      resource: resourceUrl,
      description: price.description,
      mimeType: "application/json",
      payTo: baseWallet,
      maxTimeoutSeconds: 60,
      asset: baseAsset,
      extra: { name: "USD Coin", version: "2", usdPrice: price.usd }
    });
  }

  if (solWallet) {
    accepts.push({
      scheme: "exact",
      network: "solana",
      maxAmountRequired: price.amount,
      resource: resourceUrl,
      description: price.description,
      mimeType: "application/json",
      payTo: solWallet,
      maxTimeoutSeconds: 60,
      asset: SOLANA_USDC_ASSET,
      extra: { name: "USD Coin", usdPrice: price.usd }
    });
  }

  return accepts;
}

export function build402Payload(resourceUrl, routeKey, env = {}, errorMsg = "Payment required via x402 (USDC) or valid API key.", pricingMap = ROUTE_PRICING_USDC_ATOMIC) {
  const accepts = buildPaymentRequirements(resourceUrl, routeKey, env, pricingMap);
  const body = {
    x402Version: X402_VERSION,
    error: errorMsg,
    accepts
  };
  const encodedHeader = toBase64Utf8(JSON.stringify(body));
  return {
    status: 402,
    body,
    headers: {
      "PAYMENT-REQUIRED": encodedHeader,
      "X-PAYMENT-REQUIRED": encodedHeader
    }
  };
}

export function extractX402PaymentHeader(request) {
  const h1 = typeof request?.headers?.get === "function"
    ? (request.headers.get("x-payment") || request.headers.get("payment-signature") || "")
    : String(request?.headers?.["x-payment"] || request?.headers?.["payment-signature"] || "");
  return h1.trim();
}

export function decodeX402Payment(rawHeader) {
  if (!rawHeader || rawHeader.length > 16384) return null;
  try {
    const trimmed = rawHeader.trim();
    const jsonStr = trimmed.startsWith("{") ? trimmed : fromBase64Utf8(trimmed);
    const parsed = JSON.parse(jsonStr);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    if (!parsed.scheme || !parsed.network || !parsed.payload) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function verifyX402Payment(request, resourceUrl, routeKey, env = {}, { fetchImpl = fetch, pricingMap = ROUTE_PRICING_USDC_ATOMIC } = {}) {
  const rawHeader = extractX402PaymentHeader(request);
  if (!rawHeader) {
    return {
      ok: false,
      challenge: build402Payload(resourceUrl, routeKey, env, "X-PAYMENT header required (or provide X-API-Key / Bearer token).", pricingMap)
    };
  }

  const paymentPayload = decodeX402Payment(rawHeader);
  if (!paymentPayload) {
    return {
      ok: false,
      challenge: build402Payload(resourceUrl, routeKey, env, "Invalid X-PAYMENT payload encoding.", pricingMap)
    };
  }

  const accepts = buildPaymentRequirements(resourceUrl, routeKey, env, pricingMap);
  const matchedReq = accepts.find((a) => a.network === paymentPayload.network && a.scheme === paymentPayload.scheme);
  if (!matchedReq) {
    return {
      ok: false,
      challenge: build402Payload(resourceUrl, routeKey, env, "Unsupported x402 payment scheme or network.", pricingMap)
    };
  }

  const facilitatorBase = String(env?.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL).trim().replace(/\/+$/, "");
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  const facKey = String(env?.X402_FACILITATOR_API_KEY || "").trim();
  if (facKey) headers["Authorization"] = `Bearer ${facKey}`;

  try {
    const verifyRes = await fetchImpl(`${facilitatorBase}/verify`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        x402Version: X402_VERSION,
        paymentPayload,
        paymentRequirements: matchedReq
      }),
      signal: AbortSignal.timeout(8000)
    });
    if (!verifyRes.ok) {
      return {
        ok: false,
        challenge: build402Payload(resourceUrl, routeKey, env, `x402 facilitator rejected payment (HTTP ${verifyRes.status}).`, pricingMap)
      };
    }
    const verifyJson = await verifyRes.json();
    if (!verifyJson?.isValid) {
      return {
        ok: false,
        challenge: build402Payload(resourceUrl, routeKey, env, verifyJson?.invalidReason || "x402 payment verification failed.", pricingMap)
      };
    }

    // Best-effort / required settlement (defaults to settling immediately unless X402_SETTLE=false)
    let settlement = null;
    if (String(env?.X402_SETTLE ?? "true").toLowerCase() !== "false") {
      const settleRes = await fetchImpl(`${facilitatorBase}/settle`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          x402Version: X402_VERSION,
          paymentPayload,
          paymentRequirements: matchedReq
        }),
        signal: AbortSignal.timeout(8000)
      });
      if (!settleRes.ok) {
        return {
          ok: false,
          challenge: build402Payload(resourceUrl, routeKey, env, `x402 settlement failed (HTTP ${settleRes.status}).`, pricingMap)
        };
      }
      settlement = await settleRes.json();
      if (settlement && settlement.success === false) {
        return {
          ok: false,
          challenge: build402Payload(resourceUrl, routeKey, env, settlement.errorReason || "x402 settlement rejected.", pricingMap)
        };
      }
    }

    const receiptHeader = toBase64Utf8(JSON.stringify({
      success: true,
      network: matchedReq.network,
      transaction: settlement?.transaction || verifyJson?.payer || "verified",
      payer: verifyJson?.payer || settlement?.payer || null
    }));

    return {
      ok: true,
      channel: "x402",
      payer: verifyJson?.payer || null,
      responseHeaders: {
        "X-PAYMENT-RESPONSE": receiptHeader,
        "PAYMENT-RESPONSE": receiptHeader
      }
    };
  } catch {
    return {
      ok: false,
      challenge: build402Payload(resourceUrl, routeKey, env, "x402 facilitator unreachable (fail-closed).", pricingMap)
    };
  }
}

export function buildWellKnownX402Manifest(origin, env = {}, pricingMap = ROUTE_PRICING_USDC_ATOMIC, serviceMeta = {}) {
  const configured = isX402Configured(env);
  const endpoints = Object.entries(pricingMap).map(([route, info]) => ({
    route,
    method: route === "/mcp" ? "POST" : "GET/POST",
    priceUsd: info.usd,
    atomicUsdc: info.amount,
    description: info.description,
    freeMethods: route === "/mcp" ? ["initialize", "notifications/initialized", "ping", "tools/list"] : [],
    accepts: configured ? buildPaymentRequirements(`${origin}${route}`, route, env, pricingMap) : []
  }));
  return {
    x402Version: X402_VERSION,
    service: serviceMeta.name || "edge-web-intel-api",
    version: serviceMeta.version || "1.2.0",
    x402Active: configured,
    facilitator: String(env?.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL),
    discovery: {
      openapi: `${origin}/openapi.json`,
      mcp: `${origin}/mcp`,
      health: `${origin}/health`
    },
    endpoints
  };
}
