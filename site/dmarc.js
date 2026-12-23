// DMARC as RFC 9989 describes it (May 2026, replaces RFC 7489), and the keys of DKIM.

/** Tag lists of DMARC and DKIM: "v=DMARC1; p=reject". The first of two equal tags counts. */
export function parseTags(text) {
  const tags = new Map();
  for (const part of text.split(";")) {
    const at = part.indexOf("=");
    if (at < 0) continue;
    const name = part.slice(0, at).trim().toLowerCase();
    if (name && !tags.has(name)) tags.set(name, part.slice(at + 1).trim());
  }
  return tags;
}

const POLICIES = ["none", "quarantine", "reject"];

/** null when this is no DMARC record at all. */
export function parseDmarc(text) {
  if (!/^\s*v\s*=\s*DMARC1\s*(;|$)/.test(text)) return null;
  const tags = parseTags(text);
  const policy = (name) => {
    const value = tags.get(name)?.toLowerCase();
    return POLICIES.includes(value) ? value : null;
  };
  const record = {
    text, tags, p: policy("p"), sp: policy("sp"), np: policy("np"),
    testing: tags.get("t")?.toLowerCase() === "y",
    psd: tags.get("psd")?.toLowerCase() ?? "u",
    reports: /mailto:[^\s,!]+@[^\s,!]+/i.test(tags.get("rua") ?? ""),
    problems: [],
  };
  if (!record.p) {
    record.problems.push(tags.has("p") ? { id: "bad-policy", value: tags.get("p") } : { id: "no-policy" });
    record.p = "none";
  }
  for (const name of ["sp", "np"]) {
    if (tags.has(name) && !record[name]) record.problems.push({ id: "bad-policy", value: tags.get(name), name });
  }
  for (const name of ["pct", "rf", "ri"]) if (tags.has(name)) record.problems.push({ id: "old-tag", name, value: tags.get(name) });
  return record;
}

async function ask(resolve, domain) {
  const { status, answers } = await resolve(`_dmarc.${domain}`, "TXT");
  if (status === "error") return { error: true };
  const records = answers.map(parseDmarc).filter(Boolean);
  // Two records are as good as none.
  return { record: records.length === 1 ? records[0] : null, many: records.length > 1, near: records.length ? null : answers[0] };
}

/**
 * Which record speaks for a domain? Its own; otherwise that of the organisation above it, found
 * by walking up the names (section 4.10). There is no list of public suffixes any more.
 */
export async function findDmarc(resolve, domain) {
  const own = await ask(resolve, domain);
  if (own.error) return { error: true };
  const base = { domain, many: own.many, near: own.near };
  if (own.record) return { ...base, record: own.record, at: domain, policy: own.record.p, tag: "p" };

  let labels = domain.split(".");
  const found = [];
  let organisation = null;
  // Eight questions at most: a long name continues with its last seven labels.
  labels = labels.length > 8 ? labels.slice(-7) : labels.slice(1);
  for (; labels.length > 0; labels = labels.slice(1)) {
    const name = labels.join(".");
    const { record, error } = await ask(resolve, name);
    if (error) return { error: true };
    if (!record) continue;
    found.push({ name, record });
    if (record.psd === "n" || record.psd === "y") {
      organisation = found.at(-1);
      break;
    }
  }
  organisation ??= found.at(-1);
  if (!organisation) return { ...base, record: null };
  const { record, name } = organisation;
  return { ...base, record, at: name, policy: record.sp ?? record.p, tag: record.sp ? "sp" : "p" };
}

/** With t=y the receiver acts one step more gently than the policy asks. */
export function inEffect(policy, testing) {
  return testing ? POLICIES[Math.max(0, POLICIES.indexOf(policy) - 1)] : policy;
}

// ---- DKIM ------------------------------------------------------------------

/** Names that common services use. There is no way to list the selectors of a domain. */
export const SELECTORS = [
  "google", "selector1", "selector2", "default", "k1", "k2", "k3", "s1", "s2", "mail", "dkim", "smtp",
  "zoho", "mxvault", "protonmail", "pm", "mandrill", "mailjet", "fm1", "key1", "yandex", "sig1",
];

export function parseDkim(text) {
  const tags = parseTags(text);
  if (!tags.has("p") || (tags.has("v") && tags.get("v") !== "DKIM1")) return null;
  const key = tags.get("p").replace(/\s+/g, "");
  const type = tags.get("k")?.toLowerCase() ?? "rsa";
  return {
    revoked: key === "", type, testing: (tags.get("t") ?? "").split(":").some((f) => f.trim() === "y"),
    bits: key && type === "rsa" ? rsaBits(key) : null,
  };
}

/** Length of the number n inside a SubjectPublicKeyInfo or RSAPublicKey. */
export function rsaBits(base64) {
  let bytes;
  try {
    bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
  // The longest INTEGER in the structure is n.
  let best = 0;
  const walk = (start, end, depth) => {
    for (let at = start; at + 2 <= end && depth < 6;) {
      const tag = bytes[at];
      let size = bytes[at + 1];
      let head = 2;
      if (size & 0x80) {
        const count = size & 0x7f;
        if (count === 0 || count > 3 || at + 2 + count > end) return;
        size = 0;
        for (let i = 0; i < count; i++) size = size * 256 + bytes[at + 2 + i];
        head += count;
      }
      const from = at + head;
      const to = from + size;
      if (to > end) return;
      if (tag === 0x30) walk(from, to, depth + 1);
      else if (tag === 0x03) walk(from + 1, to, depth + 1);
      else if (tag === 0x02) {
        let first = from;
        while (first < to && bytes[first] === 0) first++;
        if (first < to) best = Math.max(best, (to - first) * 8 - Math.clz32(bytes[first]) + 24);
      }
      at = to;
    }
  };
  walk(0, bytes.length, 0);
  return best || null;
}
