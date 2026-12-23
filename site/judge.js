// Puts SPF, DKIM and DMARC together: can a stranger send mail in the name of this domain?

import { SELECTORS, findDmarc, inEffect, parseDkim } from "./dmarc.js";
import { survey } from "./spf.js";

/** What people paste: a domain, an address, a link. */
export function readDomain(text) {
  const bare = text.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/^.*@/, "").split(/[/?#:\s]/)[0].replace(/\.$/, "");
  let host;
  try {
    host = new URL(`http://${bare}`).hostname; // also turns ş into xn--
  } catch {
    return null;
  }
  if (host.length > 253 || !/^(?=.*[a-z])[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$/.test(host)) return null;
  return host;
}

export async function examine(resolve, domain) {
  const [spf, dmarc, mx, keys] = await Promise.all([
    survey(resolve, domain), findDmarc(resolve, domain), resolve(domain, "MX"), findKeys(resolve, domain),
  ]);
  const receives = mx.status === "ok" && mx.answers.some((host) => host && host !== ".");
  const report = { domain, spf, dmarc, keys, receives, missing: mx.status === "none", noAnswer: Boolean(dmarc.error || spf.root.temporary || mx.status === "error") };
  return { ...report, verdict: verdict(report), advice: advice(report) };
}

async function findKeys(resolve, domain) {
  const found = [];
  await Promise.all(SELECTORS.map(async (selector) => {
    const { answers } = await resolve(`${selector}._domainkey.${domain}`, "TXT");
    const key = answers.map(parseDkim).find(Boolean);
    if (key) found.push({ selector, ...key });
  }));
  return found.sort((a, b) => a.selector.localeCompare(b.selector));
}

/**
 * What happens to a mail from a stranger with this domain in "From"? Only DMARC looks at that
 * line; SPF alone checks an address the reader never sees. But SPF that lets everybody pass
 * makes DMARC pass as well.
 */
function verdict({ dmarc, spf, noAnswer }) {
  if (noAnswer) return "unknown";
  if (spf.root.all === "pass" && !spf.root.problem) return "delivered";
  if (!dmarc.record) return "delivered";
  return { none: "delivered", quarantine: "spam", reject: "refused" }[inEffect(dmarc.policy, dmarc.record.testing)];
}

function advice({ domain, spf, dmarc, keys, receives, noAnswer }) {
  if (noAnswer) return [];
  const steps = [];
  const { root, lookups } = spf;
  if (root.all === "pass" && !root.problem) steps.push({ id: "spf-open" });
  if (root.record === null && !root.problem?.includes("records")) steps.push({ id: receives ? "spf-missing" : "spf-parked" });
  else if (root.problem) steps.push({ id: "spf-broken", why: root.problem });
  else {
    const broken = findBroken(root);
    if (broken) steps.push({ id: "spf-include", why: broken });
    if (lookups > 10) steps.push({ id: "spf-lookups", count: lookups });
    if (root.all === "neutral" || root.all === undefined) steps.push({ id: "spf-neutral" });
  }
  const { record } = dmarc;
  if (dmarc.many) steps.push({ id: "dmarc-many" });
  else if (!record) {
    if (dmarc.near) steps.push({ id: "dmarc-unreadable", text: dmarc.near });
    steps.push({ id: receives ? "dmarc-missing" : "dmarc-parked" });
  } else {
    for (const problem of record.problems) steps.push({ ...problem, id: `dmarc-${problem.id}` });
    if (record.testing) steps.push({ id: "dmarc-testing", policy: dmarc.policy });
    if (dmarc.policy === "none") steps.push({ id: record.reports ? "dmarc-none" : "dmarc-none-blind" });
    else if (dmarc.policy === "quarantine") steps.push({ id: "dmarc-quarantine" });
    if (dmarc.at === domain && dmarc.policy !== "none" && (record.sp ?? record.p) === "none") steps.push({ id: "dmarc-subdomains" });
    if (dmarc.policy !== "none" && !record.reports) steps.push({ id: "dmarc-no-reports" });
  }
  const live = keys.filter((k) => !k.revoked);
  for (const key of live) {
    if (key.bits && key.bits < 1024) steps.push({ id: "dkim-weak", ...key });
    else if (key.bits && key.bits < 2048) steps.push({ id: "dkim-short", ...key });
    if (key.testing) steps.push({ id: "dkim-testing", ...key });
  }
  if (!live.length && receives) steps.push({ id: "dkim-unseen" });
  // Tags without a meaning harm nobody: last.
  const old = (step) => Number(step.id === "dmarc-old-tag");
  return steps.sort((a, b) => old(a) - old(b));
}

function findBroken(node) {
  for (const child of node.children) {
    if (child.problem && !child.temporary) return child.problem;
    const below = findBroken(child);
    if (below) return below;
  }
  return null;
}
