import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  SsrfError,
  assertSafeUrl,
  isPrivateOrReservedIp,
  safeFetchText,
} from "../src/ssrf-guard.mjs";
import { evaluateAiBots, parseRobotsTxt } from "../src/robots-parser.mjs";
import {
  MAX_SCORECARD_BYTES,
  auditDomain,
  parseHtmlStructuredData,
  parseLlmsTxt,
} from "../src/geo-auditor.mjs";
import { CHARGE_EVENT_AUDITED, runAiReadinessAuditor } from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function makeMockFetch(routes) {
  return async (url) => {
    const entry = routes[url] ?? { status: 404, body: "Not Found", contentType: "text/plain" };
    return {
      status: entry.status ?? 200,
      headers: {
        get: (k) => {
          const low = String(k).toLowerCase();
          if (low === "content-type") return entry.contentType || "text/plain";
          if (low === "location") return entry.location || null;
          return null;
        },
      },
      text: async () => entry.body || "",
    };
  };
}

test("1. SSRF guard blocks loopback, private RFC1918, metadata, IPv6 ULA, mapped-IPv4, schemes, and creds", async () => {
  const blockedIps = [
    "127.0.0.1",
    "10.0.0.5",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "fc00::1",
    "fe80::1",
  ];
  for (const ip of blockedIps) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected blocked IP: ${ip}`);
  }
  assert.equal(isPrivateOrReservedIp("93.184.216.34"), false);

  for (const badUrl of [
    "file:///etc/passwd",
    "ftp://example.com/file",
    "http://user:pass@example.com/",
    "http://localhost/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
  ]) {
    await assert.rejects(() => assertSafeUrl(badUrl, { skipDnsLookup: true }), SsrfError);
  }

  // DNS rebinding guard
  await assert.rejects(
    () =>
      assertSafeUrl("https://evil.example/", {
        lookupImpl: async () => [{ address: "10.0.0.9", family: 4 }],
      }),
    (err) => err instanceof SsrfError && err.code === "SSRF_BLOCKED",
  );
});

test("2. SSRF guard blocks 302 redirect to cloud metadata endpoint", async () => {
  const fetchImpl = makeMockFetch({
    "https://public.example/llms.txt": {
      status: 302,
      location: "http://169.254.169.254/latest/meta-data/",
    },
  });

  await assert.rejects(
    () => safeFetchText("https://public.example/llms.txt", { fetchImpl, skipDnsLookup: true }),
    (err) => err instanceof SsrfError && err.code === "SSRF_BLOCKED",
  );
});

test("3. RFC 9309 robots.txt parser handles shared groups, wildcards, Allow ties, and Sitemap", () => {
  const robots = `
    # Global rule
    User-agent: *
    Disallow: /admin

    User-agent: GPTBot
    User-agent: ClaudeBot
    Allow: /

    User-agent: CCBot
    Disallow: /

    User-agent: PerplexityBot
    Disallow: /
    Allow: /

    Sitemap: https://example.com/custom-sitemap.xml
  `;
  const parsed = parseRobotsTxt(robots);
  assert.deepEqual(parsed.sitemaps, ["https://example.com/custom-sitemap.xml"]);

  const { aiBots } = evaluateAiBots(robots);
  assert.equal(aiBots.GPTBot, "allowed");
  assert.equal(aiBots.ClaudeBot, "allowed");
  assert.equal(aiBots.CCBot, "disallowed");
  assert.equal(aiBots.PerplexityBot, "allowed"); // Allow wins tie against Disallow: /
  assert.equal(aiBots.OAI_SearchBot, "unspecified"); // wildcard only bans /admin
});

test("4. Soft-404 HTML pages are rejected for /llms.txt", () => {
  const soft404 = parseLlmsTxt({
    ok: true,
    contentType: "text/html; charset=utf-8",
    text: "<!doctype html><html><body>Not found</body></html>",
    bytes: 50,
  });
  assert.equal(soft404.present, false);

  const real = parseLlmsTxt({
    ok: true,
    contentType: "text/plain",
    text: "# Example\n\n## Docs\n- [Guide](https://example.com/docs)\n- [API](https://example.com/api)\n",
    bytes: 85,
  });
  assert.equal(real.present, true);
  assert.equal(real.sectionsCount, 2);
  assert.equal(real.linksCount, 2);
});

test("5. Full A+ domain scores 100/100 with zero priorityFixes", async () => {
  const origin = "https://ideal.example";
  const fetchImpl = makeMockFetch({
    [`${origin}/`]: {
      contentType: "text/html",
      body: `<!doctype html><html><head>
        <link rel="canonical" href="${origin}/" />
        <meta property="og:title" content="Ideal AI Site" />
        <meta property="og:description" content="Built for agents" />
        <script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization"},{"@type":["SoftwareApplication","WebAPI"]}]}</script>
      </head></html>`,
    },
    [`${origin}/robots.txt`]: {
      body: [
        "User-agent: GPTBot\nAllow: /",
        "User-agent: OAI-SearchBot\nAllow: /",
        "User-agent: ClaudeBot\nAllow: /",
        "User-agent: PerplexityBot\nAllow: /",
        "User-agent: Google-Extended\nAllow: /",
        "User-agent: CCBot\nAllow: /",
        `Sitemap: ${origin}/sitemap-index.xml`,
      ].join("\n"),
    },
    [`${origin}/llms.txt`]: {
      body: "# Ideal\n## Docs\n- [API](https://ideal.example/api)\n",
    },
    [`${origin}/llms-full.txt`]: {
      body: "# Ideal Full Reference\nDetailed docs...",
    },
    [`${origin}/.well-known/agent-card.json`]: {
      contentType: "application/json",
      body: JSON.stringify({
        name: "Ideal Agent",
        protocolVersion: "0.3.0",
        skills: [{ id: "search" }, { id: "audit" }],
      }),
    },
    [`${origin}/sitemap-index.xml`]: {
      contentType: "application/xml",
      body: `<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></sitemapindex>`,
    },
  });

  const card = await auditDomain(origin, { fetchImpl, skipDnsLookup: true });
  assert.equal(card.domain, "ideal.example");
  assert.equal(card.geoScore, 100);
  assert.equal(card.grade, "A+");
  assert.equal(card.agentCard.path, "/.well-known/agent-card.json");
  assert.equal(card.agentCard.skillsCount, 2);
  assert.deepEqual(card.structuredData.jsonLdTypes, ["Organization", "SoftwareApplication", "WebAPI"]);
  assert.equal(card.priorityFixes.length, 0);
  assert.ok(Buffer.byteLength(JSON.stringify(card), "utf8") <= MAX_SCORECARD_BYTES);
});

test("6. Agent Card falls back to /.well-known/agent.json when agent-card.json is 404", async () => {
  const origin = "https://fallback.example";
  const fetchImpl = makeMockFetch({
    [`${origin}/`]: { body: "<html></html>", contentType: "text/html" },
    [`${origin}/.well-known/agent.json`]: {
      contentType: "application/json",
      body: JSON.stringify({ version: "1.2", skills: [{ id: "quote" }] }),
    },
  });

  const card = await auditDomain(origin, { fetchImpl, skipDnsLookup: true });
  assert.equal(card.agentCard.present, true);
  assert.equal(card.agentCard.path, "/.well-known/agent.json");
  assert.equal(card.agentCard.protocolVersion, "1.2");
  assert.equal(card.agentCard.skillsCount, 1);
});

test("7. Blocked/barebones site grades F and returns top 5 prioritized fixes", async () => {
  const origin = "https://closed.example";
  const fetchImpl = makeMockFetch({
    [`${origin}/`]: { body: "<html><head><title>Plain</title></head></html>", contentType: "text/html" },
    [`${origin}/robots.txt`]: { body: "User-agent: *\nDisallow: /\n" },
  });

  const card = await auditDomain(origin, { fetchImpl, skipDnsLookup: true });
  assert.equal(card.geoScore, 0);
  assert.equal(card.grade, "F");
  assert.equal(card.aiBots.GPTBot, "disallowed");
  assert.equal(card.priorityFixes.length, 5);
  assert.ok(card.priorityFixes.some((f) => /robots\.txt/i.test(f)));
  assert.ok(card.priorityFixes.some((f) => /llms\.txt/i.test(f)));
});

test("8. JSON-LD parser skips malformed blocks gracefully", () => {
  const res = parseHtmlStructuredData(`
    <script type="application/ld+json">{ invalid json</script>
    <script type="application/ld+json">{"@type":"FAQPage"}</script>
    <link rel="canonical" href="https://ok.example/" />
  `);
  assert.deepEqual(res.jsonLdTypes, ["FAQPage"]);
  assert.equal(res.hasCanonical, true);
  assert.equal(res.hasOpenGraph, false);
});

test("9. Scorecard stays strictly <=2.5 KB even with 40 noisy JSON-LD types", async () => {
  const origin = "https://noisy.example";
  const bigGraph = Array.from({ length: 40 }, (_, i) => ({
    "@type": `VeryLongCustomSchemaTypeName_${i}_Extended`,
  }));
  const fetchImpl = makeMockFetch({
    [`${origin}/`]: {
      contentType: "text/html",
      body: `<script type="application/ld+json">${JSON.stringify({ "@graph": bigGraph })}</script>`,
    },
  });

  const card = await auditDomain(origin, { fetchImpl, skipDnsLookup: true });
  assert.ok(Buffer.byteLength(JSON.stringify(card), "utf8") <= MAX_SCORECARD_BYTES);
});

test("10. Real local loopback HTTP server end-to-end audit (allowLoopbackForTest=true)", async () => {
  const server = http.createServer((req, res) => {
    if (req.url === "/robots.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("User-agent: GPTBot\nAllow: /\nUser-agent: ClaudeBot\nAllow: /\n");
      return;
    }
    if (req.url === "/llms.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("# Loopback Demo\n## Endpoints\n- [Home](http://127.0.0.1/)\n");
      return;
    }
    if (req.url === "/.well-known/agent-card.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ protocolVersion: "0.3", skills: [{ id: "ping" }] }));
      return;
    }
    if (req.url === "/sitemap.xml") {
      res.writeHead(200, { "Content-Type": "application/xml" });
      res.end("<urlset></urlset>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(
      '<html><head><link rel="canonical" href="http://127.0.0.1/"/><meta property="og:title" content="Demo"/><meta property="og:description" content="Loopback"/><script type="application/ld+json">{"@type":"WebSite"}</script></head></html>',
    );
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const card = await auditDomain(`http://127.0.0.1:${port}`, { allowLoopbackForTest: true });
    assert.equal(card.llmsTxt.present, true);
    assert.equal(card.agentCard.present, true);
    assert.equal(card.structuredData.hasSitemap, true);
    assert.equal(card.aiBots.GPTBot, "allowed");
    assert.ok(card.geoScore >= 80);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("11. PPE billing charges only succeeded domains, skips SSRF targets, and stops at limitReached", async () => {
  const pushed = [];
  const charges = [];
  const fetchImpl = makeMockFetch({
    "https://a.example/": { body: "<html></html>", contentType: "text/html" },
    "https://b.example/": { body: "<html></html>", contentType: "text/html" },
    "https://c.example/": { body: "<html></html>", contentType: "text/html" },
  });

  const summary = await runAiReadinessAuditor(
    {
      urls: [
        "https://a.example",
        "http://169.254.169.254/latest/meta-data/",
        "https://b.example",
        "https://c.example",
      ],
    },
    {
      fetchImpl,
      skipDnsLookup: true,
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev);
        return { eventChargeLimitReached: charges.length >= 2 };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );

  assert.equal(pushed.length, 2);
  assert.equal(summary.errors.length, 1);
  assert.equal(summary.errors[0].errorCode, "SSRF_BLOCKED");
  assert.equal(summary.chargedCount, 2);
  assert.equal(summary.limitReached, true);
  assert.deepEqual(charges, [
    { eventName: CHARGE_EVENT_AUDITED, count: 1 },
    { eventName: CHARGE_EVENT_AUDITED, count: 1 },
  ]);
});

test("12. Official .actor/*.json schemas & PPE pricing configuration are valid", () => {
  const actor = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/actor.json"), "utf8"));
  const input = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/input_schema.json"), "utf8"));
  const dataset = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/dataset_schema.json"), "utf8"));
  const ppe = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/pay_per_event.json"), "utf8"));

  assert.equal(actor.actorSpecification, 1);
  assert.equal(actor.dockerfile, "../Dockerfile");
  assert.equal(input.schemaVersion, 1);
  assert.deepEqual(input.properties.urls.prefill, ["https://apify.com"]);
  assert.equal(dataset.actorSpecification, 1);
  assert.ok(dataset.views.overview.transformation.fields.includes("geoScore"));
  assert.ok(dataset.views.overview.transformation.fields.includes("priorityFixes"));

  const ev = ppe.find((o) => "domain-geo-audited" in o)?.["domain-geo-audited"];
  assert.ok(ev);
  assert.equal(ev.eventPriceUsd, 0.01);
  assert.equal(ev.isPrimaryEvent, true);
});
