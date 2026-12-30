/**
 * Deterministic Offline Unit Test Suite for x402 Micro-Payments + Free-Discovery Remote MCP (/mcp)
 * Verifies:
 *  - Zero node:* imports in src/x402.mjs (Cloudflare Workers compatibility)
 *  - /.well-known/x402.json public discovery manifest
 *  - /mcp initialize & tools/list are FREE (zero friction for marketplaces/agents)
 *  - /v1/* & /mcp tools/call enforce HTTP 402 + valid PAYMENT-REQUIRED header when X402_PAY_TO is set
 *  - Fail-closed 402 on malformed X-PAYMENT, invalid verification, settlement rejection, or facilitator outage
 *  - Paid pass-through emits X-PAYMENT-RESPONSE + PAYMENT-RESPONSE receipt headers
 *  - Traditional X-API-Key / Bearer / RapidAPI bypasses 402 cleanly
 *  - Node HTTP server (server.mjs) preserves pre-body 402 & /mcp routing
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, { MAX_POST_BODY_BYTES } from "../src/worker.mjs";
import { createNodeServer } from "../server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`PASS [${passed}]: ${name}`);
}

const DEMO_BASE_WALLET = "0x1111111111111111111111111111111111111111";
const DEMO_SOL_WALLET = "So11111111111111111111111111111111111111112";

function encodePayment(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function makeMockFacilitator({ verifyOk = true, settleOk = true, throwNet = false } = {}) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    if (throwNet) throw new Error("Simulated facilitator network outage");
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({
        isValid: verifyOk,
        payer: "0x2222222222222222222222222222222222222222",
        invalidReason: verifyOk ? undefined : "invalid_signature"
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (url.endsWith("/settle")) {
      return new Response(JSON.stringify({
        success: settleOk,
        transaction: "0xdeadbeef00000000000000000000000000000000000000000000000000000001",
        payer: "0x2222222222222222222222222222222222222222",
        errorReason: settleOk ? undefined : "insufficient_balance"
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("not found", { status: 404 });
  };
  return { fn, calls };
}

await test("[x402] Cloudflare Workers compatibility: src/x402.mjs has ZERO node:* imports or require()", () => {
  const content = fs.readFileSync(path.join(SRC_DIR, "x402.mjs"), "utf8");
  assert.equal(/\bfrom\s+["']node:/.test(content), false);
  assert.equal(/\bimport\s*\(\s*["']node:/.test(content), false);
  assert.equal(/\brequire\s*\(/.test(content), false);
});

await test("[x402] /health reports v1.2.0, mcpEndpoint, and x402Active status", async () => {
  const rOff = await worker.fetch(new Request("https://api.example.com/health"), { API_ENVIRONMENT: "production" });
  assert.equal(rOff.status, 200);
  const jOff = await rOff.json();
  assert.equal(jOff.version, "1.2.0");
  assert.equal(jOff.mcpEndpoint, "/mcp");
  assert.equal(jOff.x402Ready, true);
  assert.equal(jOff.x402Active, false);

  const rOn = await worker.fetch(new Request("https://api.example.com/health"), {
    API_ENVIRONMENT: "production",
    X402_PAY_TO: DEMO_BASE_WALLET
  });
  const jOn = await rOn.json();
  assert.equal(jOn.x402Active, true);
});

await test("[x402] GET /.well-known/x402.json exposes free public discovery manifest with Base + Solana accepts", async () => {
  const res = await worker.fetch(new Request("https://api.example.com/.well-known/x402.json"), {
    API_ENVIRONMENT: "production",
    X402_PAY_TO: DEMO_BASE_WALLET,
    X402_SOLANA_PAY_TO: DEMO_SOL_WALLET
  });
  assert.equal(res.status, 200);
  const manifest = await res.json();
  assert.equal(manifest.x402Version, 1);
  assert.equal(manifest.x402Active, true);
  assert.equal(manifest.discovery.mcp, "https://api.example.com/mcp");
  assert.ok(manifest.endpoints.length >= 8);
  const auditEp = manifest.endpoints.find(e => e.route === "/v1/audit");
  assert.equal(auditEp.priceUsd, "0.005");
  assert.equal(auditEp.accepts.length, 2);
  assert.equal(auditEp.accepts[0].network, "base");
  assert.equal(auditEp.accepts[0].payTo, DEMO_BASE_WALLET);
  assert.equal(auditEp.accepts[1].network, "solana");
  assert.equal(auditEp.accepts[1].payTo, DEMO_SOL_WALLET);
});

await test("[MCP] POST /mcp initialize & tools/list are FREE even in strict production with no credentials", async () => {
  const env = { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET };

  const rInit = await worker.fetch(new Request("https://api.example.com/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
  }), env);
  assert.equal(rInit.status, 200);
  const jInit = await rInit.json();
  assert.equal(jInit.result.serverInfo.name, "edge-web-intel-mcp");

  const rList = await worker.fetch(new Request("https://api.example.com/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
  }), env);
  assert.equal(rList.status, 200);
  const jList = await rList.json();
  assert.equal(jList.result.tools.length, 7);
  assert.ok(jList.result.tools.some(t => t.name === "agent_readiness"));
  assert.ok(jList.result.tools.some(t => t.name === "b2b_contacts"));
});

await test("[x402] Unpaid /v1/audit returns HTTP 402 + base64 PAYMENT-REQUIRED BEFORE reading POST body", async () => {
  const env = { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET };
  let bodyPulled = false;
  const spyStream = new ReadableStream({
    pull(controller) {
      bodyPulled = true;
      controller.enqueue(new TextEncoder().encode('{"url":"https://example.com"}'));
      controller.close();
    }
  }, { highWaterMark: 0 });

  const req = new Request("https://api.example.com/v1/audit", {
    method: "POST",
    body: spyStream,
    duplex: "half"
  });
  const res = await worker.fetch(req, env);
  assert.equal(res.status, 402);
  assert.equal(bodyPulled, false, "Body stream must not be read before x402 payment succeeds");
  assert.equal(res.headers.get("cache-control"), "private, no-store");
  const hdr = res.headers.get("payment-required");
  assert.ok(hdr, "PAYMENT-REQUIRED header must be present");
  const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  assert.equal(decoded.x402Version, 1);
  assert.equal(decoded.accepts[0].maxAmountRequired, "5000");
  assert.equal(decoded.accepts[0].payTo, DEMO_BASE_WALLET);
});

await test("[x402] Fail-closed 402 on malformed X-PAYMENT, invalid verify, failed settle, and facilitator outage", async () => {
  const validPayment = encodePayment({
    x402Version: 1,
    scheme: "exact",
    network: "base",
    payload: { signature: "0xabc", authorization: { from: "0x2222" } }
  });

  // 1. Malformed base64/JSON
  const rBad = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-PAYMENT": "not-valid-base64!!!" }
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET });
  assert.equal(rBad.status, 402);

  // 2. Facilitator verify returns isValid: false
  const fVerifyFail = makeMockFacilitator({ verifyOk: false });
  const rVerifyFail = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-PAYMENT": validPayment }
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET, __X402_FETCH__: fVerifyFail.fn });
  assert.equal(rVerifyFail.status, 402);
  assert.equal(fVerifyFail.calls.length, 1);

  // 3. Facilitator settle returns success: false
  const fSettleFail = makeMockFacilitator({ verifyOk: true, settleOk: false });
  const rSettleFail = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-PAYMENT": validPayment }
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET, __X402_FETCH__: fSettleFail.fn });
  assert.equal(rSettleFail.status, 402);
  assert.equal(fSettleFail.calls.length, 2);

  // 4. Facilitator network timeout/outage -> fail-closed 402
  const fNetFail = makeMockFacilitator({ throwNet: true });
  const rNetFail = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-PAYMENT": validPayment }
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET, __X402_FETCH__: fNetFail.fn });
  assert.equal(rNetFail.status, 402);
});

await test("[x402 + MCP] Verified payment passes through with X-PAYMENT-RESPONSE receipt on /v1/* and /mcp tools/call", async () => {
  const validPayment = encodePayment({
    x402Version: 1,
    scheme: "exact",
    network: "base",
    payload: { signature: "0xabc", authorization: { from: "0x2222" } }
  });

  // 1. /v1/audit passes payment -> hits SSRF validator (400) WITH receipt header
  const fac1 = makeMockFacilitator({ verifyOk: true, settleOk: true });
  const rV1 = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-PAYMENT": validPayment }
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET, __X402_FETCH__: fac1.fn });
  assert.equal(rV1.status, 400); // passed x402 -> reached SSRF shield
  assert.equal(fac1.calls.length, 2); // /verify + /settle
  const receipt1 = JSON.parse(Buffer.from(rV1.headers.get("x-payment-response"), "base64").toString("utf8"));
  assert.equal(receipt1.success, true);
  assert.equal(receipt1.network, "base");

  // 2. /mcp tools/call unpaid -> 402 with exact route price ($0.008 for b2b_contacts = 8000 atomic)
  const rMcp402 = await worker.fetch(new Request("https://api.example.com/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "b2b_contacts", arguments: { url: "http://127.0.0.1/" } }
    })
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET });
  assert.equal(rMcp402.status, 402);
  const b402 = await rMcp402.json();
  assert.equal(b402.accepts[0].maxAmountRequired, "8000");

  // 3. /mcp tools/call paid -> executes engine cleanly (hits SSRF -> MCP isError: true) WITH receipt
  const fac2 = makeMockFacilitator({ verifyOk: true, settleOk: true });
  const rMcpPaid = await worker.fetch(new Request("https://api.example.com/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validPayment },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "b2b_contacts", arguments: { url: "http://127.0.0.1/" } }
    })
  }), { API_ENVIRONMENT: "production", X402_PAY_TO: DEMO_BASE_WALLET, __X402_FETCH__: fac2.fn });
  assert.equal(rMcpPaid.status, 200);
  assert.ok(rMcpPaid.headers.get("payment-response"));
  const jPaid = await rMcpPaid.json();
  assert.equal(jPaid.result.isError, true);
  assert.match(jPaid.result.content[0].text, /SSRF blocked/i);

  // 4. Traditional X-API-Key bypasses x402 cleanly
  const rKey = await worker.fetch(new Request("https://api.example.com/v1/audit?url=http://127.0.0.1/", {
    headers: { "X-API-Key": "secret-key-123" }
  }), { API_ENVIRONMENT: "production", API_BEARER_KEY: "secret-key-123", X402_PAY_TO: DEMO_BASE_WALLET });
  assert.equal(rKey.status, 400);
  assert.equal(rKey.headers.get("x-payment-response"), null);
});

await test("[x402] Node HTTP server (server.mjs) supports /.well-known/x402.json, /mcp, and pre-body 402", async () => {
  const srv = createNodeServer({
    API_ENVIRONMENT: "production",
    X402_PAY_TO: DEMO_BASE_WALLET
  });
  await new Promise(resolve => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const rDisc = await fetch(`${base}/.well-known/x402.json`);
    assert.equal(rDisc.status, 200);
    const disc = await rDisc.json();
    assert.equal(disc.x402Active, true);

    const rMcp = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
    });
    assert.equal(rMcp.status, 200);
    const jMcp = await rMcp.json();
    assert.equal(jMcp.result.tools.length, 7);

    // Oversized unpaid POST /v1/audit must return 402 pre-body (never 413!)
    const big = "{" + "x".repeat(MAX_POST_BODY_BYTES + 2048);
    const r402 = await fetch(`${base}/v1/audit`, { method: "POST", body: big });
    assert.equal(r402.status, 402);
    assert.ok(r402.headers.get("payment-required"));
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});

console.log(`\nALL_${passed}_X402_MCP_TESTS_PASSED!`);
