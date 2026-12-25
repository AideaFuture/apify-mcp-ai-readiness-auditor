/**
 * Zero-browser GEO/AEO & AI-Agent Readiness Auditor.
 * Audits:
 * - /llms.txt & /llms-full.txt (with soft-404 HTML guard)
 * - /.well-known/agent-card.json (fallback /.well-known/agent.json)
 * - /robots.txt AI crawler policies (GPTBot, OAI_SearchBot, ClaudeBot, PerplexityBot, Google_Extended, CCBot)
 * - /sitemap.xml (or robots.txt Sitemap directive)
 * - Homepage JSON-LD schema.org types, canonical link, and OpenGraph completeness
 *
 * Returns a strict <=2,500 byte (<2.5 KB) JSON scorecard optimized for MCP agents.
 */

import { evaluateAiBots } from "./robots-parser.mjs";
import { assertSafeUrl, safeFetchText } from "./ssrf-guard.mjs";

export const MAX_SCORECARD_BYTES = 2500;

function looksLikeHtml(contentType, text) {
  if (contentType && contentType.includes("text/html")) return true;
  return /^\s*(?:<!doctype\s+html|<html[\s>])/i.test(String(text ?? "").slice(0, 256));
}

export function parseLlmsTxt(res) {
  if (!res || !res.ok || !res.text || !res.text.trim()) {
    return { present: false, bytes: 0, sectionsCount: 0, linksCount: 0 };
  }
  if (looksLikeHtml(res.contentType, res.text)) {
    return { present: false, bytes: 0, sectionsCount: 0, linksCount: 0 };
  }
  const sectionsCount = (res.text.match(/^#{1,6}\s+\S+/gm) || []).length;
  const linksCount = (res.text.match(/\[[^\]]+\]\(https?:\/\/[^)]+\)/g) || []).length;
  return {
    present: true,
    bytes: res.bytes,
    sectionsCount,
    linksCount,
  };
}

export function parseLlmsFullTxt(res) {
  if (!res || !res.ok || !res.text || !res.text.trim() || looksLikeHtml(res.contentType, res.text)) {
    return { present: false, bytes: 0 };
  }
  return { present: true, bytes: res.bytes };
}

export function parseAgentCard(res, pathUsed) {
  if (!res || !res.ok || !res.text || looksLikeHtml(res.contentType, res.text)) {
    return null;
  }
  let obj;
  try {
    obj = JSON.parse(res.text);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const skills = Array.isArray(obj.skills) ? obj.skills.length : 0;
  const protocolVersion =
    typeof obj.protocolVersion === "string"
      ? obj.protocolVersion
      : typeof obj.version === "string"
        ? obj.version
        : null;
  return {
    present: true,
    path: pathUsed,
    protocolVersion,
    skillsCount: skills,
  };
}

function collectJsonLdTypes(node, set) {
  if (!node) return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdTypes(item, set);
    return;
  }
  if (typeof node !== "object") return;
  if (typeof node["@type"] === "string" && node["@type"].trim()) {
    set.add(node["@type"].trim());
  } else if (Array.isArray(node["@type"])) {
    for (const t of node["@type"]) {
      if (typeof t === "string" && t.trim()) set.add(t.trim());
    }
  }
  if (node["@graph"]) collectJsonLdTypes(node["@graph"], set);
}

export function parseHtmlStructuredData(html) {
  const src = String(html ?? "");
  const types = new Set();

  const ldRe = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = ldRe.exec(src)) !== null) {
    try {
      const parsed = JSON.parse(match[1].trim());
      collectJsonLdTypes(parsed, types);
    } catch {
      // Skip malformed JSON-LD blocks without failing the whole domain audit.
    }
  }

  const hasCanonical = /<link\b[^>]*rel=["'][^"']*\bcanonical\b[^"']*["'][^>]*>/i.test(src);
  const hasOgTitle = /<meta\b[^>]*property=["']og:title["'][^>]*>/i.test(src);
  const hasOgDesc = /<meta\b[^>]*property=["']og:description["'][^>]*>/i.test(src);
  const hasOgImage = /<meta\b[^>]*property=["']og:image["'][^>]*>/i.test(src);
  const hasOpenGraph = hasOgTitle && (hasOgDesc || hasOgImage);

  return {
    jsonLdTypes: [...types].slice(0, 12),
    hasCanonical,
    hasOpenGraph,
  };
}

export function isValidSitemap(res) {
  if (!res || !res.ok || !res.text) return false;
  return /<(?:urlset|sitemapindex)\b/i.test(res.text);
}

export function computeGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

export function scoreAndRecommend({ llmsTxt, llmsFullTxt, agentCard, aiBots, structuredData }) {
  let score = 0;
  const candidates = []; // { pts, text }

  // 1. llms.txt (20 pts)
  if (llmsTxt.present) {
    score += 12;
    if (llmsTxt.sectionsCount > 0) score += 4;
    else candidates.push({ pts: 4, text: "Add Markdown section headings (# / ##) to /llms.txt" });
    if (llmsTxt.linksCount > 0) score += 4;
    else candidates.push({ pts: 4, text: "Add curated Markdown resource links to /llms.txt" });
  } else {
    candidates.push({ pts: 20, text: "Publish /llms.txt with concise headings and canonical documentation links" });
  }

  // 2. llms-full.txt (8 pts)
  if (llmsFullTxt.present) {
    score += 8;
  } else {
    candidates.push({ pts: 8, text: "Publish /llms-full.txt containing consolidated plain-Markdown docs for RAG" });
  }

  // 3. A2A Agent Card (18 pts)
  if (agentCard.present) {
    score += 12;
    if (agentCard.skillsCount > 0) score += 6;
    else candidates.push({ pts: 6, text: "Declare structured skills[] entries inside your A2A agent card" });
  } else {
    candidates.push({ pts: 18, text: "Publish /.well-known/agent-card.json describing agent capabilities and skills" });
  }

  // 4. AI crawler robots.txt permissions (24 pts = 6 bots * 4)
  const blockedBots = [];
  const unspecifiedBots = [];
  for (const [botKey, status] of Object.entries(aiBots)) {
    if (status === "allowed") score += 4;
    else if (status === "unspecified") {
      score += 2;
      unspecifiedBots.push(botKey);
    } else {
      blockedBots.push(botKey);
    }
  }
  if (blockedBots.length > 0) {
    candidates.push({
      pts: blockedBots.length * 4,
      text: `Unblock AI search/discovery bots in robots.txt: ${blockedBots.join(", ")}`,
    });
  } else if (unspecifiedBots.length > 0) {
    candidates.push({
      pts: unspecifiedBots.length * 2,
      text: `Add explicit Allow rules in robots.txt for: ${unspecifiedBots.slice(0, 4).join(", ")}`,
    });
  }

  // 5. Structured data & metadata (30 pts)
  if (structuredData.hasSitemap) score += 8;
  else candidates.push({ pts: 8, text: "Expose a valid /sitemap.xml and link it from robots.txt" });

  if (structuredData.jsonLdTypes.length > 0) score += 10;
  else candidates.push({ pts: 10, text: "Add schema.org JSON-LD (Organization, SoftwareApplication, FAQPage) to homepage" });

  if (structuredData.hasCanonical) score += 6;
  else candidates.push({ pts: 6, text: "Add a <link rel=\"canonical\"> tag to prevent duplicate AI citations" });

  if (structuredData.hasOpenGraph) score += 6;
  else candidates.push({ pts: 6, text: "Add OpenGraph tags (og:title, og:description, og:image) for rich link previews" });

  const geoScore = Math.max(0, Math.min(100, score));
  candidates.sort((a, b) => b.pts - a.pts);

  return {
    geoScore,
    grade: computeGrade(geoScore),
    priorityFixes: candidates.slice(0, 5).map((c) => c.text),
  };
}

function renderScorecardMarkdown(card) {
  const bots = Object.entries(card.aiBots)
    .map(([k, v]) => `${k}:${v}`)
    .join(", ");
  const lines = [
    `### GEO/AI-Readiness: ${card.domain} — **${card.geoScore}/100 (${card.grade})**`,
    `llms.txt: ${card.llmsTxt.present ? `${card.llmsTxt.bytes}B` : "missing"} | llms-full.txt: ${card.llmsFullTxt.present ? `${card.llmsFullTxt.bytes}B` : "missing"} | agentCard: ${card.agentCard.present ? card.agentCard.path : "missing"}`,
    `Sitemap: ${card.structuredData.hasSitemap} | JSON-LD: ${card.structuredData.jsonLdTypes.join(", ") || "none"} | Canonical: ${card.structuredData.hasCanonical} | OG: ${card.structuredData.hasOpenGraph}`,
    `Bots: ${bots}`,
  ];
  if (card.priorityFixes.length > 0) {
    lines.push("**Top Fixes:**");
    for (const fix of card.priorityFixes.slice(0, 3)) lines.push(`- ${fix}`);
  }
  return lines.join("\n");
}

function byteLen(obj) {
  return Buffer.byteLength(JSON.stringify(obj), "utf8");
}

export function enforceBudget(card, maxBytes = MAX_SCORECARD_BYTES) {
  let guard = 0;
  while (byteLen(card) > maxBytes && guard < 100) {
    guard += 1;
    if (card.structuredData.jsonLdTypes.length > 3) {
      card.structuredData.jsonLdTypes.pop();
    } else if (card.priorityFixes.length > 2) {
      card.priorityFixes.pop();
    } else if (card.tokenOptimizedMarkdown && card.tokenOptimizedMarkdown.length > 100) {
      card.tokenOptimizedMarkdown = `${card.tokenOptimizedMarkdown.slice(0, card.tokenOptimizedMarkdown.length - 80)}...`;
    } else {
      break;
    }
  }
  return card;
}

/**
 * Runs a full zero-browser GEO/AEO & AI-agent readiness audit for one domain/URL.
 */
export async function auditDomain(rawUrl, options = {}) {
  const fetchOpts = {
    fetchImpl: options.fetchImpl || globalThis.fetch,
    timeoutMs: options.timeoutMs ?? 6000,
    allowLoopbackForTest: Boolean(options.allowLoopbackForTest),
    skipDnsLookup: Boolean(options.skipDnsLookup),
    lookupImpl: options.lookupImpl,
  };

  // Validate root URL up front (blocks SSRF before issuing any endpoint probe).
  const parsed = await assertSafeUrl(rawUrl, {
    allowLoopbackForTest: fetchOpts.allowLoopbackForTest,
    skipDnsLookup: fetchOpts.skipDnsLookup,
    ...(fetchOpts.lookupImpl ? { lookupImpl: fetchOpts.lookupImpl } : {}),
  });
  const origin = parsed.origin;
  const domain = parsed.host;

  const tryFetch = async (url) => {
    try {
      return await safeFetchText(url, fetchOpts);
    } catch {
      return { ok: false, status: 0, url, contentType: "", text: "", bytes: 0, error: "BLOCKED_OR_ERROR" };
    }
  };

  const [homeRes, robotsRes, llmsRes, llmsFullRes, cardPrimaryRes] = await Promise.all([
    tryFetch(`${origin}/`),
    tryFetch(`${origin}/robots.txt`),
    tryFetch(`${origin}/llms.txt`),
    tryFetch(`${origin}/llms-full.txt`),
    tryFetch(`${origin}/.well-known/agent-card.json`),
  ]);

  let agentCard = parseAgentCard(cardPrimaryRes, "/.well-known/agent-card.json");
  if (!agentCard) {
    const cardFallbackRes = await tryFetch(`${origin}/.well-known/agent.json`);
    agentCard = parseAgentCard(cardFallbackRes, "/.well-known/agent.json") || {
      present: false,
      path: null,
      protocolVersion: null,
      skillsCount: 0,
    };
  }

  const { aiBots, sitemaps } = evaluateAiBots(robotsRes.ok ? robotsRes.text : "");
  const sitemapCandidate = sitemaps[0] || `${origin}/sitemap.xml`;
  let sitemapRes = await tryFetch(sitemapCandidate);
  if (!isValidSitemap(sitemapRes) && sitemapCandidate !== `${origin}/sitemap.xml`) {
    sitemapRes = await tryFetch(`${origin}/sitemap.xml`);
  }

  const htmlMeta = parseHtmlStructuredData(homeRes.ok ? homeRes.text : "");
  const llmsTxt = parseLlmsTxt(llmsRes);
  const llmsFullTxt = parseLlmsFullTxt(llmsFullRes);
  const structuredData = {
    hasSitemap: isValidSitemap(sitemapRes),
    jsonLdTypes: htmlMeta.jsonLdTypes,
    hasCanonical: htmlMeta.hasCanonical,
    hasOpenGraph: htmlMeta.hasOpenGraph,
  };

  const { geoScore, grade, priorityFixes } = scoreAndRecommend({
    llmsTxt,
    llmsFullTxt,
    agentCard,
    aiBots,
    structuredData,
  });

  const scorecard = {
    domain,
    geoScore,
    grade,
    llmsTxt,
    llmsFullTxt,
    agentCard,
    aiBots,
    structuredData,
    priorityFixes,
  };
  if (options.includeMarkdownSummary !== false) {
    scorecard.tokenOptimizedMarkdown = renderScorecardMarkdown(scorecard);
  }

  return enforceBudget(scorecard);
}
