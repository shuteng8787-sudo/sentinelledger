/**
 * SentinelLedger Unified Edge API (Cloudflare Workers Free Tier, <2ms CPU target).
 * Serves precomputed D1-D3 compliance, consent & exploit-velocity feeds with optional x402 Base USDC gate.
 */

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "Access-Control-Allow-Origin": "*",
      ...extraHeaders,
    },
  });
}

function checkX402Gate(request, env) {
  if (env.X402_ENABLED !== "true" || !env.X402_PAY_TO) return null;
  if (!request.headers.get("X-PAYMENT")) {
    return jsonResponse(
      {
        error: "payment_required",
        protocol: "x402",
        network: env.X402_NETWORK || "base",
        asset: "USDC",
        price_usd: env.X402_PRICE_USD || "0.01",
        pay_to: env.X402_PAY_TO,
      },
      402,
      { "X-Payment-Required": "x402" }
    );
  }
  return null;
}

async function loadJson(baseUrl, relPath) {
  const upstream = await fetch(`${baseUrl}${relPath}`, { cf: { cacheTtl: 600 } });
  if (!upstream.ok) return { error: jsonResponse({ ok: false, error: `Upstream HTTP ${upstream.status}` }, 502) };
  return { data: await upstream.json() };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const base = String(env.BASE_SNAPSHOT_URL || "").replace(/\/+$/, "");

    if (path === "/" || path === "/v1/health") {
      return jsonResponse({
        ok: true,
        service: "sentinelledger-api",
        x402_enabled: env.X402_ENABLED === "true",
        routes: ["/v1/health", "/v1/d1/crawl", "/v1/d2/exploits", "/v1/d3/regs"],
      });
    }

    const gated = checkX402Gate(request, env);
    if (gated) return gated;

    if (path === "/v1/d1/crawl") {
      const { data, error } = await loadJson(base, "/d1/data/crawl_latest.json");
      if (error) return error;
      const category = url.searchParams.get("category")?.trim().toLowerCase();
      const bot = url.searchParams.get("bot")?.trim();
      const hasLlms = url.searchParams.get("has_llms_txt")?.trim().toLowerCase();
      const hasTdm = url.searchParams.get("has_tdmrep")?.trim().toLowerCase();
      const q = url.searchParams.get("q")?.trim().toLowerCase();
      let items = Array.isArray(data.domains) ? data.domains : [];
      if (category) items = items.filter((d) => String(d.category || "").toLowerCase() === category);
      if (hasLlms === "true" || hasLlms === "false") items = items.filter((d) => Boolean(d.llms_txt?.present) === (hasLlms === "true"));
      if (hasTdm === "true" || hasTdm === "false") items = items.filter((d) => Boolean(d.tdmrep?.present) === (hasTdm === "true"));
      if (q) items = items.filter((d) => `${d.domain} ${d.category}`.toLowerCase().includes(q));
      if (bot) {
        items = items.map((d) => ({
          domain: d.domain,
          category: d.category,
          bot,
          directive: (d.bot_policies || {})[bot] || "unspecified",
          policy_sha256: d.policy_sha256,
        }));
      }
      return jsonResponse({ generated_at: data.generated_at, count: items.length, domains: items });
    }

    if (path === "/v1/d2/exploits") {
      const { data, error } = await loadJson(base, "/d2/data/exploits_latest.json");
      if (error) return error;
      const pkg = url.searchParams.get("package")?.trim().toLowerCase();
      const kevOnly = url.searchParams.get("kev_only")?.trim().toLowerCase() === "true";
      const spikeOnly = url.searchParams.get("spike_only")?.trim().toLowerCase() === "true";
      const minEpss = Number(url.searchParams.get("min_epss") || 0);
      let items = Array.isArray(data.advisories) ? data.advisories : [];
      if (pkg) items = items.filter((a) => String(a.package || "").toLowerCase().includes(pkg));
      if (kevOnly) items = items.filter((a) => Boolean(a.in_cisa_kev));
      if (spikeOnly) items = items.filter((a) => Boolean(a.velocity_spike));
      if (minEpss > 0) items = items.filter((a) => Number(a.epss || 0) >= minEpss);
      return jsonResponse({ generated_at: data.generated_at, attributions: data.attributions || [], count: items.length, advisories: items });
    }

    if (path === "/v1/d3/regs") {
      const { data, error } = await loadJson(base, "/d3/data/reg_latest.json");
      if (error) return error;
      const track = url.searchParams.get("track")?.trim().toLowerCase();
      const docType = url.searchParams.get("type")?.trim().toLowerCase();
      const openComments = url.searchParams.get("open_comments")?.trim().toLowerCase() === "true";
      const q = url.searchParams.get("q")?.trim().toLowerCase();
      let items = Array.isArray(data.documents) ? data.documents : [];
      if (track) items = items.filter((d) => String(d.track || "").toLowerCase().includes(track));
      if (docType) items = items.filter((d) => String(d.type || "").toLowerCase() === docType);
      if (openComments) items = items.filter((d) => typeof d.days_to_comment_close === "number" && d.days_to_comment_close >= 0);
      if (q) items = items.filter((d) => `${d.title} ${d.abstract} ${(d.agencies || []).join(" ")}`.toLowerCase().includes(q));
      return jsonResponse({ generated_at: data.generated_at, count: items.length, documents: items });
    }

    return jsonResponse({ ok: false, error: "not_found" }, 404);
  },
};
