/**
 * RFC 9309-aligned robots.txt parser evaluating AI crawler access rules at root path '/'.
 * Tracks: GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot.
 */

export const AI_BOT_DEFS = Object.freeze([
  { key: "GPTBot", token: "gptbot" },
  { key: "OAI_SearchBot", token: "oai-searchbot" },
  { key: "ClaudeBot", token: "claudebot" },
  { key: "PerplexityBot", token: "perplexitybot" },
  { key: "Google_Extended", token: "google-extended" },
  { key: "CCBot", token: "ccbot" },
]);

function stripComment(line) {
  const idx = line.indexOf("#");
  return (idx >= 0 ? line.slice(0, idx) : line).trim();
}

function matchPathRule(pattern, targetPath = "/") {
  if (!pattern) return false;
  // Convert RFC 9309 wildcard '*' and end-anchor '$' to regex safely.
  const escaped = pattern
    .replace(/[.+?^{}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  const hasEndAnchor = pattern.endsWith("$");
  const reStr = hasEndAnchor ? `^${escaped.slice(0, -2)}$` : `^${escaped}`;
  try {
    return new RegExp(reStr).test(targetPath);
  } catch {
    return targetPath.startsWith(pattern);
  }
}

export function parseRobotsTxt(rawText) {
  const groups = [];
  const sitemaps = [];
  let currentGroup = null;
  let lastLineWasAgent = false;

  for (const rawLine of String(rawText ?? "").split(/\r?\n/)) {
    const line = stripComment(rawLine);
    if (!line) {
      lastLineWasAgent = false;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon < 0) continue;

    const directive = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (directive === "sitemap") {
      if (value) sitemaps.push(value);
      continue;
    }

    if (directive === "user-agent") {
      const token = value.toLowerCase();
      if (!token) continue;
      if (!currentGroup || !lastLineWasAgent) {
        currentGroup = { agents: [token], rules: [] };
        groups.push(currentGroup);
      } else {
        currentGroup.agents.push(token);
      }
      lastLineWasAgent = true;
      continue;
    }

    lastLineWasAgent = false;
    if (!currentGroup) continue;

    if (directive === "allow" || directive === "disallow") {
      currentGroup.rules.push({ type: directive, path: value });
    }
  }

  return { groups, sitemaps };
}

function evaluateRules(rules, targetPath = "/") {
  if (!rules || rules.length === 0) return null;

  let bestLen = -1;
  let bestType = null;
  let sawEmptyDisallow = false;

  for (const rule of rules) {
    if (rule.type === "disallow" && rule.path === "") {
      sawEmptyDisallow = true;
      continue;
    }
    if (!matchPathRule(rule.path, targetPath)) continue;
    const len = rule.path.replace(/\$/g, "").length;
    // RFC 9309 §2.2.2: longest match wins; Allow wins ties with Disallow.
    if (len > bestLen || (len === bestLen && rule.type === "allow")) {
      bestLen = len;
      bestType = rule.type;
    }
  }

  if (bestType === "disallow") return "disallowed";
  if (bestType === "allow" || sawEmptyDisallow) return "allowed";
  return null;
}

/**
 * Evaluates all 6 major AI crawlers against parsed robots.txt at root path '/'.
 * Returns: { aiBots: { GPTBot, OAI_SearchBot, ... }, sitemaps: string[] }
 */
export function evaluateAiBots(robotsText, targetPath = "/") {
  const { groups, sitemaps } = parseRobotsTxt(robotsText);
  const wildcardGroups = groups.filter((g) => g.agents.includes("*"));
  const wildcardRules = wildcardGroups.flatMap((g) => g.rules);
  const wildcardDecision = evaluateRules(wildcardRules, targetPath);

  const aiBots = {};
  for (const bot of AI_BOT_DEFS) {
    const specificGroups = groups.filter((g) => g.agents.includes(bot.token));
    if (specificGroups.length > 0) {
      const specificDecision = evaluateRules(
        specificGroups.flatMap((g) => g.rules),
        targetPath,
      );
      aiBots[bot.key] = specificDecision || wildcardDecision || "allowed";
    } else {
      aiBots[bot.key] = wildcardDecision || "unspecified";
    }
  }

  return { aiBots, sitemaps };
}
