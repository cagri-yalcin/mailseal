// SPF as RFC 7208 describes it. Pure logic: DNS comes in as a function.
//
//   resolve(name, type) -> { status: "ok" | "none" | "error", answers: [...] }
//   TXT: text   A, AAAA: address   MX, PTR: host name
//
// test/rfc7208 holds the test suite of the standard; every case of it passes.

import { inNetwork, parseAddress, parseV4, parseV6 } from "./address.js";

const MAX_LOOKUPS = 10;
const MAX_VOID = 2;

class Stop extends Error {
  constructor(result, why) {
    super(why);
    this.result = result;
  }
}
const permerror = (why) => new Stop("permerror", why);
const temperror = (why) => new Stop("temperror", why);

const RESULT = { "+": "pass", "-": "fail", "~": "softfail", "?": "neutral" };

// ---- reading a record ------------------------------------------------------

export function isSpf(text) {
  return /^v=spf1( |$)/i.test(text);
}

const MACRO = "%(?:%|_|-|\\{[slodiphcrtvSLODIPHCRTV]\\d*[rR]?[-.+,/_=]*\\})";
const MACRO_STRING = new RegExp(`^(?:${MACRO}|[\\x21-\\x24\\x26-\\x7e])*$`);
// A domain-spec has to end in a macro or in something that can be a top-level domain.
const DOMAIN_SPEC = new RegExp(`^(?:${MACRO}|[\\x21-\\x24\\x26-\\x7e])*(?:${MACRO}|\\.(?=[A-Za-z0-9-]*[A-Za-z-])[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\\.?)$`);

/** Reads the whole record first: a mistake at the end spoils it for every address. */
export function parseSpf(text) {
  const mechanisms = [];
  const modifiers = new Map();
  for (const term of text.split(" ").slice(1).filter(Boolean)) {
    const modifier = /^([A-Za-z][A-Za-z0-9._-]*)=(.*)$/s.exec(term);
    if (modifier) {
      const name = modifier[1].toLowerCase();
      const value = modifier[2];
      if (name === "redirect" || name === "exp") {
        if (modifiers.has(name)) throw permerror(`${name}= is written twice`);
        if (!validSpec(value, name === "exp")) throw permerror(`${term} holds no valid domain`);
      } else if (!MACRO_STRING.test(value) || badMacro(value)) throw permerror(`${term} is not valid`);
      modifiers.set(name, value);
      continue;
    }
    mechanisms.push(parseMechanism(term));
  }
  return { mechanisms, modifiers };
}

function parseMechanism(term) {
  const match = /^([-+?~]?)([A-Za-z][A-Za-z0-9]*)([:/].*)?$/s.exec(term);
  if (!match) throw permerror(`${term} is not valid`);
  const [, sign, rawName, rest = ""] = match;
  const name = rawName.toLowerCase();
  const found = { term, result: RESULT[sign || "+"], name };
  switch (name) {
    case "all":
      if (rest) throw permerror(`${term}: all takes no value`);
      return found;
    case "include":
    case "exists":
      if (!rest.startsWith(":") || !validSpec(rest.slice(1))) throw permerror(`${term} holds no valid domain`);
      return { ...found, domain: rest.slice(1) };
    case "ptr":
      if (rest && (!rest.startsWith(":") || !validSpec(rest.slice(1)))) throw permerror(`${term} holds no valid domain`);
      return { ...found, domain: rest.slice(1) || null };
    case "a":
    case "mx": {
      const cidr = /^(.*?)(?:\/(\d+))?(?:\/\/(\d+))?$/s.exec(rest);
      const [, target, four, six] = cidr;
      if (target && (!target.startsWith(":") || !validSpec(target.slice(1)))) throw permerror(`${term} holds no valid domain`);
      return { ...found, domain: target.slice(1) || null, four: bits(four, 32, term), six: bits(six, 128, term) };
    }
    case "ip4":
    case "ip6": {
      const parts = /^:([^/]*)(?:\/(\d+))?$/.exec(rest);
      const address = parts && (name === "ip4" ? parseV4(parts[1]) : parseV6(parts[1]));
      if (address === null || address === undefined) throw permerror(`${term} holds no valid address`);
      const width = name === "ip4" ? 32 : 128;
      return { ...found, address, version: name === "ip4" ? 4 : 6, bits: bits(parts[2], width, term) };
    }
    default:
      throw permerror(`${rawName} is no mechanism of SPF`);
  }
}

function bits(text, most, term) {
  if (text === undefined) return most;
  if (/^0\d/.test(text) || Number(text) > most) throw permerror(`${term}: /${text} is not possible`);
  return Number(text);
}

function badMacro(text, exp = false) {
  for (const [, letter, digits] of text.matchAll(/%\{([a-z])(\d*)/gi)) {
    if (digits && Number(digits) === 0) return true;
    if (!exp && /[crt]/i.test(letter)) return true;
  }
  return false;
}

const validSpec = (text) => DOMAIN_SPEC.test(text) && !badMacro(text);

// ---- check_host ------------------------------------------------------------

/** The question of a receiving server: may `ip` send mail for `sender`? */
export async function checkHost({ ip, sender, helo = "", resolve, receiver = "unknown" }) {
  const address = parseAddress(ip);
  const at = sender.lastIndexOf("@");
  const local = at > 0 ? sender.slice(0, at) : "postmaster";
  const domain = (at >= 0 ? sender.slice(at + 1) : sender) || helo;
  const state = {
    address, resolve, helo, receiver, local,
    sender: `${local}@${domain}`, senderDomain: domain, lookups: 0, voids: 0, path: [],
  };
  if (!plausible(domain)) return { result: "none", why: "no domain that could have a record", path: [] };
  try {
    return { ...(await check(state, domain, true)), lookups: state.lookups, path: state.path };
  } catch (error) {
    if (!(error instanceof Stop)) throw error;
    return { result: error.result, why: error.message, lookups: state.lookups, path: state.path };
  }
}

function plausible(domain) {
  const labels = domain.replace(/\.$/, "").split(".");
  return domain.length <= 253 && labels.length > 1 && labels.every((l) => l.length > 0 && l.length < 64);
}

export async function fetchSpf(resolve, domain) {
  const { status, answers } = await resolve(domain, "TXT");
  if (status === "error") throw temperror(`no answer from DNS about ${domain}`);
  const records = answers.filter(isSpf);
  if (records.length > 1) throw permerror(`${domain} has ${records.length} SPF records; only one is allowed`);
  return records[0] ?? null;
}

async function check(state, domain, outermost) {
  const text = plausible(domain) ? await fetchSpf(state.resolve, domain) : null;
  if (text === null) return { result: "none", why: `${domain} has no SPF record` };
  const { mechanisms, modifiers } = parseSpf(text);
  for (const mechanism of mechanisms) {
    if (!(await matches(state, mechanism, domain))) continue;
    const found = { result: mechanism.result, why: mechanism.term, at: domain };
    if (found.result === "fail" && outermost && modifiers.has("exp")) {
      found.explanation = await explain(state, modifiers.get("exp"), domain);
    }
    return found;
  }
  if (modifiers.has("redirect")) {
    count(state);
    const target = await expand(state, modifiers.get("redirect"), domain);
    const found = await check(state, target, outermost);
    if (found.result === "none") throw permerror(`redirect leads to ${target}, which has no SPF record`);
    return found;
  }
  return { result: "neutral", why: "nothing in the record matches", at: domain };
}

function count(state) {
  if (++state.lookups > MAX_LOOKUPS) throw permerror(`more than ${MAX_LOOKUPS} DNS lookups`);
}

async function lookup(state, name, type) {
  const found = await state.resolve(name, type);
  if (found.status === "error") throw temperror(`no answer from DNS about ${name}`);
  if (!found.answers.length && ++state.voids > MAX_VOID) throw permerror(`more than ${MAX_VOID} lookups without an answer`);
  return found.answers;
}

async function matches(state, m, domain) {
  const { address } = state;
  const near = (text) => {
    const other = parseAddress(text);
    return other !== null && other.version === address.version &&
      inNetwork(address.value, other.value, address.version === 4 ? m.four : m.six, address.version);
  };
  switch (m.name) {
    case "all": return true;
    case "ip4":
    case "ip6": return m.version === address.version && inNetwork(address.value, m.address, m.bits, m.version);
    case "include": {
      count(state);
      const target = await expand(state, m.domain, domain);
      const inner = await check(state, target, false);
      if (inner.result === "none") throw permerror(`${target} is included and has no SPF record`);
      if (inner.result === "pass") state.path.push(target);
      return inner.result === "pass";
    }
    case "exists":
      count(state);
      return (await lookup(state, await expand(state, m.domain, domain), "A")).length > 0;
    case "a": {
      count(state);
      const target = m.domain ? await expand(state, m.domain, domain) : domain;
      return (await lookup(state, target, address.version === 4 ? "A" : "AAAA")).some(near);
    }
    case "mx": {
      count(state);
      const target = m.domain ? await expand(state, m.domain, domain) : domain;
      const hosts = await lookup(state, target, "MX");
      if (hosts.length > 10) throw permerror(`${target} names more than 10 mail servers`);
      for (const host of hosts) {
        if ((await lookup(state, host, address.version === 4 ? "A" : "AAAA")).some(near)) return true;
      }
      return false;
    }
    case "ptr": {
      count(state);
      const target = (m.domain ? await expand(state, m.domain, domain) : domain).toLowerCase();
      return (await validatedNames(state)).some((name) => under(name, target));
    }
  }
}

const under = (name, domain) => name === domain || name.endsWith(`.${domain}`);

/** Names of the address that lead back to it. Errors mean no match here, not an error. */
async function validatedNames(state) {
  const { address, resolve } = state;
  const { status, answers } = await resolve(reverseName(address), "PTR");
  if (status !== "ok") return [];
  const names = [];
  for (const name of answers.slice(0, 10)) {
    const back = await resolve(name, address.version === 4 ? "A" : "AAAA");
    if (back.status === "ok" && back.answers.some((a) => parseAddress(a)?.value === address.value)) {
      names.push(name.replace(/\.$/, "").toLowerCase());
    }
  }
  return names;
}

function reverseName(address) {
  const parts = macroAddress(address).split(".").reverse().join(".");
  return address.version === 4 ? `${parts}.in-addr.arpa` : `${parts}.ip6.arpa`;
}

function macroAddress({ version, value }) {
  if (version === 4) return [24n, 16n, 8n, 0n].map((shift) => (value >> shift) & 255n).join(".");
  return [...value.toString(16).padStart(32, "0")].join(".");
}

// ---- macros ----------------------------------------------------------------

async function expand(state, text, domain, exp = false) {
  let out = "";
  let last = 0;
  for (const match of text.matchAll(/%(?:([%_-])|\{([a-z])(\d*)(r?)([-.+,/_=]*)\})/gi)) {
    out += text.slice(last, match.index);
    last = match.index + match[0].length;
    if (match[1]) out += { "%": "%", _: " ", "-": "%20" }[match[1]];
    else {
      const [, , letter, digits, reverse, delimiters] = match;
      let value = await macroValue(state, letter.toLowerCase(), domain);
      if (digits || reverse || delimiters) {
        const separators = delimiters || ".";
        let parts = [""];
        for (const c of value) separators.includes(c) ? parts.push("") : (parts[parts.length - 1] += c);
        if (reverse) parts.reverse();
        if (digits) parts = parts.slice(-Number(digits));
        value = parts.join(".");
      }
      out += letter === letter.toUpperCase() ? escapeUrl(value) : value;
    }
  }
  out += text.slice(last);
  if (exp) return out;
  // Too long for DNS: whole labels are dropped from the left.
  while (out.replace(/\.$/, "").length > 253) out = out.slice(out.indexOf(".") + 1);
  return out.replace(/\.$/, "");
}

const escapeUrl = (text) =>
  [...new TextEncoder().encode(text)].map((b) => {
    const c = String.fromCharCode(b);
    return /[A-Za-z0-9._~-]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }).join("");

async function macroValue(state, letter, domain) {
  switch (letter) {
    case "s": return state.sender;
    case "l": return state.local;
    case "o": return state.senderDomain;
    case "d": return domain;
    case "i": return macroAddress(state.address);
    case "v": return state.address.version === 4 ? "in-addr" : "ip6";
    case "h": return state.helo;
    case "c": return state.address.version === 4 ? macroAddress(state.address) : state.address.text;
    case "r": return state.receiver;
    case "t": return String(Math.floor(Date.now() / 1000));
    case "p": {
      const names = await validatedNames(state);
      return names.find((n) => n === domain.toLowerCase()) ?? names.find((n) => under(n, domain.toLowerCase())) ?? names[0] ?? "unknown";
    }
  }
}

async function explain(state, spec, domain) {
  try {
    const { status, answers } = await state.resolve(await expand(state, spec, domain), "TXT");
    if (status !== "ok" || answers.length !== 1) return undefined;
    const [text] = answers;
    if (!/^[\x20-\x7e]*$/.test(text) || /%(?![%_-]|\{[slodiphcrtv]\d*r?[-.+,/_=]*\})/i.test(text) || badMacro(text, true)) return undefined;
    return await expand(state, text, domain, true);
  } catch (error) {
    if (error instanceof Stop) return undefined;
    throw error;
  }
}

// ---- the record as a whole -------------------------------------------------

/**
 * Follows every include and redirect, without asking about one address. Shows what a domain
 * owner cannot see in the record: how many lookups it costs, and how many addresses may send.
 */
export async function survey(resolve, domain) {
  const seen = new Set();
  const total = { lookups: 0, addresses: 0n, open: false, problems: [] };

  async function visit(name) {
    const node = { domain: name, record: null, lookups: 0, children: [], problem: null, terms: [] };
    const key = name.toLowerCase();
    if (seen.has(key) && seen.size > 60) return node;
    seen.add(key);
    try {
      node.record = await fetchSpf(resolve, name);
      if (node.record === null) {
        node.problem = `${name} has no SPF record`;
        return node;
      }
      const { mechanisms, modifiers } = parseSpf(node.record);
      let closed = false;
      for (const m of mechanisms) {
        if (m.name === "all") {
          node.all = m.result;
          closed = true;
          break;
        }
        await follow(node, m, name);
      }
      const next = modifiers.get("redirect");
      if (next && !closed) {
        total.lookups++;
        if (next.includes("%")) node.terms.push({ term: `redirect=${next}`, macro: true });
        else if (total.lookups < 40) {
          const child = await visit(next);
          child.via = "redirect";
          node.children.push(child);
          node.all = child.all;
        }
      }
    } catch (error) {
      if (!(error instanceof Stop)) throw error;
      node.problem = error.message;
      node.temporary = error.result === "temperror";
    }
    return node;
  }

  async function follow(node, m, name) {
    const passes = m.result === "pass";
    if (m.name === "ip4") {
      if (passes) total.addresses += 1n << BigInt(32 - m.bits);
      node.terms.push({ term: m.term });
      return;
    }
    if (m.name === "ip6") {
      node.terms.push({ term: m.term });
      return;
    }
    total.lookups++;
    node.terms.push({ term: m.term, macro: Boolean(m.domain?.includes("%")) });
    if (m.domain?.includes("%") || total.lookups > 40) return;
    const target = m.domain ?? name;
    if (m.name === "include") {
      const child = await visit(target);
      child.via = "include";
      node.children.push(child);
    } else if (m.name === "a" || m.name === "mx") {
      let hosts = [target];
      if (m.name === "mx") hosts = (await resolve(target, "MX")).answers.slice(0, 10);
      for (const host of hosts) {
        const { answers } = await resolve(host, "A");
        if (passes) total.addresses += BigInt(answers.length) << BigInt(32 - m.four);
      }
    }
  }

  const root = await visit(domain);
  return { root, ...total };
}
