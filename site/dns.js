// DNS over HTTPS: the browser cannot ask DNS itself. Cloudflare answers, Google is the reserve.

const SERVERS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];
const NUMBER = { A: 1, MX: 15, TXT: 16, AAAA: 28, PTR: 12 };

export function makeResolver(fetcher = (...args) => fetch(...args)) {
  const cache = new Map();
  return (name, type) => {
    const key = `${type} ${name.toLowerCase()}`;
    if (!cache.has(key)) cache.set(key, ask(fetcher, name, type));
    return cache.get(key);
  };
}

async function ask(fetcher, name, type) {
  for (const server of SERVERS) {
    try {
      const response = await fetcher(`${server}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(6000),
      });
      if (!response.ok) continue;
      return readAnswer(await response.json(), type);
    } catch {
      continue;
    }
  }
  return { status: "error", answers: [] };
}

/** 0 is an answer, 3 says the name does not exist; everything else is a failure. */
export function readAnswer(body, type) {
  if (body.Status !== 0 && body.Status !== 3) return { status: "error", answers: [] };
  const answers = (body.Answer ?? []).filter((a) => a.type === NUMBER[type]).map(({ data }) => {
    if (type === "TXT") return joinText(data);
    if (type === "MX") return data.trim().split(/\s+/)[1]?.replace(/(.)\.$/, "$1") ?? "";
    return data.replace(/\.$/, "");
  });
  return { status: answers.length || body.Status === 0 ? "ok" : "none", answers };
}

/** A text record comes in pieces of up to 255 characters: "v=spf1 inc" "lude:x -all". */
export function joinText(data) {
  const pieces = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/gs)].map((m) => m[1]);
  if (!pieces.length) return data;
  return pieces.join("").replace(/\\(\d{3}|.)/gs, (_, c) => (c.length === 3 ? String.fromCharCode(Number(c)) : c));
}
