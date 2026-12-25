/**
 * Apify Actor entrypoint for `apify-mcp-ai-readiness-auditor`.
 * Bills custom PPE event `domain-geo-audited` ($0.01) ONLY after a valid domain scorecard
 * is computed & pushed (never bills SSRF-blocked or invalid URLs).
 */

import { auditDomain } from "./geo-auditor.mjs";

export const CHARGE_EVENT_AUDITED = "domain-geo-audited";
export const CHARGE_EVENT_ACTOR_START = "actor-start";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  urls: ["https://apify.com"],
  timeoutMs: 6000,
  includeMarkdownSummary: true,
});

export async function runAiReadinessAuditor(rawInput, deps = {}) {
  const input = {
    urls: Array.isArray(rawInput?.urls) ? rawInput.urls : [],
    timeoutMs: rawInput?.timeoutMs ?? 6000,
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
  };

  if (input.urls.length === 0) {
    throw new Error("Input 'urls' must be a non-empty array of HTTP/HTTPS URLs or domains");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const log = deps.log || console;
  const audit = deps.auditDomain || auditDomain;

  if (deps.chargeActorStart) {
    try {
      const startCharge = await charge({ eventName: CHARGE_EVENT_ACTOR_START, count: 1 });
      if (startCharge?.eventChargeLimitReached) {
        return { results: [], errors: [], chargedCount: 0, limitReached: true };
      }
    } catch {
      // Synthetic apify-actor-start may be active in Apify Console instead.
    }
  }

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const rawUrl of input.urls) {
    try {
      const scorecard = await audit(rawUrl, {
        timeoutMs: input.timeoutMs,
        includeMarkdownSummary: input.includeMarkdownSummary,
        fetchImpl: deps.fetchImpl,
        allowLoopbackForTest: deps.allowLoopbackForTest,
        skipDnsLookup: deps.skipDnsLookup,
        lookupImpl: deps.lookupImpl,
      });

      await pushData(scorecard);
      results.push(scorecard);

      const chargeRes = await charge({ eventName: CHARGE_EVENT_AUDITED, count: 1 });
      chargedCount += 1;
      if (chargeRes?.eventChargeLimitReached) {
        limitReached = true;
        log.info?.(`[ai-readiness] Charge limit reached after ${chargedCount} domain(s); stopping cleanly.`);
        break;
      }
    } catch (err) {
      const rec = {
        url: String(rawUrl),
        errorCode: err?.code || "ERROR",
        errorMessage: err?.message || String(err),
      };
      errors.push(rec);
      log.warn?.(`[ai-readiness] Skipped ${rec.url} (${rec.errorCode}): ${rec.errorMessage}`);
    }
  }

  return { results, errors, chargedCount, limitReached };
}

async function main() {
  if (process.argv.includes("--local")) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runAiReadinessAuditor(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const { Actor } = await import("apify");
  await Actor.init();
  try {
    const input = (await Actor.getInput()) || DEFAULT_LOCAL_INPUT;
    const summary = await runAiReadinessAuditor(input, {
      pushData: (item) => Actor.pushData(item),
      charge: ({ eventName, count }) => Actor.charge({ eventName, count }),
      chargeActorStart: process.env.PPE_CHARGE_ACTOR_START === "1",
      log: {
        info: (m) => console.log(m),
        warn: (m) => console.warn(m),
      },
    });
    console.log(
      `[done] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
    );
  } finally {
    await Actor.exit();
  }
}

const invokedDirectly =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (invokedDirectly) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
