import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ENV = {
  BASE_SNAPSHOT_URL: "https://example.test/sentinelledger",
  X402_ENABLED: "false",
  X402_NETWORK: "base",
  X402_PRICE_USD: "0.01",
  X402_PAY_TO: "",
};

function makeFetchMock() {
  return async (url) => {
    const s = String(url);
    if (s.endsWith("/d1/data/crawl_latest.json")) {
      return new Response(
        JSON.stringify({
          generated_at: "2026-12-23T00:00:00Z",
          domains: [
            { domain: "openai.com", category: "ai_labs", llms_txt: { present: false }, tdmrep: { present: false }, bot_policies: { GPTBot: "allow" }, policy_sha256: "abc" },
            { domain: "docs.anthropic.com", category: "dev_docs", llms_txt: { present: true }, tdmrep: { present: true }, bot_policies: { GPTBot: "disallow" }, policy_sha256: "def" },
          ],
        }),
        { status: 200 }
      );
    }
    if (s.endsWith("/d2/data/exploits_latest.json")) {
      return new Response(
        JSON.stringify({
          generated_at: "2026-12-23T00:00:00Z",
          attributions: ["FIRST EPSS", "CISA KEV (CC0)", "OSV.dev / GHSA (CC BY 4.0)"],
          advisories: [
            { id: "GHSA-1", package: "langchain", in_cisa_kev: true, epss: 0.85, velocity_spike: true },
            { id: "GHSA-2", package: "gradio", in_cisa_kev: false, epss: 0.02, velocity_spike: false },
          ],
        }),
        { status: 200 }
      );
    }
    if (s.endsWith("/d3/data/reg_latest.json")) {
      return new Response(
        JSON.stringify({
          generated_at: "2026-12-23T00:00:00Z",
          documents: [
            { document_number: "2026-1", title: "Export Controls on AI Chips", type: "Rule", track: "Compute & Export Control", abstract: "BIS rule", agencies: ["BIS"], days_to_comment_close: 12 },
            { document_number: "2026-2", title: "AI Safety Notice", type: "Notice", track: "AI Safety & Standards", abstract: "NIST", agencies: ["NIST"], days_to_comment_close: null },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("not found", { status: 404 });
  };
}

test("health route returns service metadata", async () => {
  const res = await worker.fetch(new Request("https://api.test/v1/health"), ENV);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.service, "sentinelledger-api");
  assert.deepEqual(body.routes.length, 4);
});

test("x402 gate returns 402 when enabled without X-PAYMENT", async () => {
  const res = await worker.fetch(
    new Request("https://api.test/v1/d1/crawl"),
    { ...ENV, X402_ENABLED: "true", X402_PAY_TO: "0x0000000000000000000000000000000000000001" }
  );
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.protocol, "x402");
  assert.equal(body.asset, "USDC");
});

test("D1, D2, and D3 filter routes work cleanly", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = makeFetchMock();
  try {
    const r1 = await worker.fetch(new Request("https://api.test/v1/d1/crawl?has_llms_txt=true&bot=GPTBot"), ENV);
    assert.equal(r1.status, 200);
    const b1 = await r1.json();
    assert.equal(b1.count, 1);
    assert.equal(b1.domains[0].domain, "docs.anthropic.com");
    assert.equal(b1.domains[0].directive, "disallow");

    const r2 = await worker.fetch(new Request("https://api.test/v1/d2/exploits?kev_only=true&min_epss=0.5"), ENV);
    assert.equal(r2.status, 200);
    const b2 = await r2.json();
    assert.equal(b2.count, 1);
    assert.equal(b2.advisories[0].package, "langchain");

    const r3 = await worker.fetch(new Request("https://api.test/v1/d3/regs?open_comments=true&track=export"), ENV);
    assert.equal(r3.status, 200);
    const b3 = await r3.json();
    assert.equal(b3.count, 1);
    assert.equal(b3.documents[0].document_number, "2026-1");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("unknown route returns 404", async () => {
  const res = await worker.fetch(new Request("https://api.test/v1/nope"), ENV);
  assert.equal(res.status, 404);
});
