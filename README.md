# MCP llms.txt, AI Crawler & Agent-Readiness (GEO/AEO) Auditor

> **Is your website visible to ChatGPT, Claude, Perplexity, Google AI, and autonomous A2A agents?**
> Zero-browser (**`<1.5s`**), SSRF-hardened Apify Actor & MCP tool that audits any domain and returns a compact **`<2.5 KB` JSON GEO/AEO scorecard** with deterministic `0–100` scoring and top 5 priority fixes.

![Runtime](https://img.shields.io/badge/runtime-zero--browser%20Node.js%2022-emerald)
![Latency](https://img.shields.io/badge/latency-%3C1.5s%20per%20domain-blue)
![Security](https://img.shields.io/badge/SSRF-hardened-green)
![Payload](https://img.shields.io/badge/output-%3C2.5%20KB%20MCP--ready-purple)
![License](https://img.shields.io/badge/license-MIT-yellow)

---

## What It Audits (100-Point Deterministic Rubric)

| Signal | Points | Details |
| :--- | ---: | :--- |
| `/llms.txt` | **20** | Presence (12), Markdown section headings (4), curated links (4). Soft-404 HTML rejected. |
| `/llms-full.txt` | **8** | Presence & byte size for deep RAG ingestion. |
| `/.well-known/agent-card.json` *(or `agent.json`)* | **18** | Valid A2A JSON card (12), declared `skills[]` (6), `protocolVersion`. |
| `robots.txt` AI Crawlers | **24** | RFC 9309 evaluation for `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot` (`allowed=4`, `unspecified=2`, `disallowed=0`). |
| Structured Data & Metadata | **30** | Valid `/sitemap.xml` (8), `schema.org` JSON-LD `@type`s (10), canonical link (6), OpenGraph completeness (6). |

Grades: `A+` (`95–100`), `A` (`90–94`), `B` (`80–89`), `C` (`70–79`), `D` (`55–69`), `F` (`<55`).

---

## Security & Margin Architecture

- **Zero Headless Browser**: Pure Node.js `fetch` — runs in `<1.5s` per domain with minimal Apify compute cost.
- **Strict SSRF Protection**: Blocks non-HTTP(S) schemes, embedded credentials, private RFC 1918 ranges, loopback, CGNAT, cloud metadata (`169.254.169.254`, `metadata.google.internal`), IPv6 ULA / mapped IPv4, DNS-rebind resolutions, and `301/302/307/308` redirect hops to internal IPs.
- **Honest Pay-Per-Event Billing**: Failed or SSRF-blocked URLs are **never charged**.

---

## Pay-Per-Event Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Lightweight zero-browser Actor initialization | `$0.001` |
| **`domain-geo-audited`** *(primary)* | Per successfully audited domain returning a `<2.5 KB` JSON scorecard | **`$0.01`** |

---

## Input & Output Example

**Input:**
```json
{
  "urls": ["https://apify.com"],
  "timeoutMs": 6000,
  "includeMarkdownSummary": true
}
```

**Output (`<2.5 KB` JSON):**
```json
{
  "domain": "ideal.example",
  "geoScore": 100,
  "grade": "A+",
  "llmsTxt": { "present": true, "bytes": 54, "sectionsCount": 2, "linksCount": 1 },
  "llmsFullTxt": { "present": true, "bytes": 38 },
  "agentCard": { "present": true, "path": "/.well-known/agent-card.json", "protocolVersion": "0.3.0", "skillsCount": 2 },
  "aiBots": {
    "GPTBot": "allowed",
    "OAI_SearchBot": "allowed",
    "ClaudeBot": "allowed",
    "PerplexityBot": "allowed",
    "Google_Extended": "allowed",
    "CCBot": "allowed"
  },
  "structuredData": {
    "hasSitemap": true,
    "jsonLdTypes": ["Organization", "SoftwareApplication", "WebAPI"],
    "hasCanonical": true,
    "hasOpenGraph": true
  },
  "priorityFixes": []
}
```

---

## Connect via Apify MCP Server

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?actors=aideafuture/apify-mcp-ai-readiness-auditor"
    }
  }
}
```

---

## Local Verification

```bash
npm run check
npm test
npm run local -- --input='{"urls":["https://apify.com"]}'
```

## License

[MIT](./LICENSE) © 2026 AideaFuture
