// Three invented domains, so that the page has something to show without asking anybody.

const DATA = {
  "bakery.example": { MX: ["mail.bakery.example"] },
  "mail.bakery.example": { A: ["192.0.2.10"] },

  "shop.example": {
    MX: ["mx.post.example"],
    TXT: ["v=spf1 mx a include:_spf.post.example include:letters.example include:tickets.example ~all"],
  },
  "_dmarc.shop.example": { TXT: ["v=DMARC1; p=none; pct=50"] },
  "mx.post.example": { A: ["198.51.100.5"] },
  "_spf.post.example": { TXT: ["v=spf1 include:_a.post.example include:_b.post.example include:_c.post.example ~all"] },
  "_a.post.example": { TXT: ["v=spf1 ip4:198.51.100.0/24 ip4:203.0.113.0/25 ~all"] },
  "_b.post.example": { TXT: ["v=spf1 ip4:203.0.113.128/25 ~all"] },
  "_c.post.example": { TXT: ["v=spf1 ip6:2001:db8:4000::/36 ~all"] },
  "letters.example": { TXT: ["v=spf1 include:a.letters.example include:b.letters.example ~all"] },
  "a.letters.example": { TXT: ["v=spf1 ip4:192.0.2.0/25 ~all"] },
  "b.letters.example": { TXT: ["v=spf1 ip4:192.0.2.128/25 ~all"] },
  "tickets.example": { TXT: ["v=spf1 a:out.tickets.example ip4:192.0.2.77 ~all"] },
  "out.tickets.example": { A: ["192.0.2.78"] },

  "bank.example": { MX: ["mx1.bank.example"], TXT: ["v=spf1 ip4:203.0.113.16/28 -all"] },
  "_dmarc.bank.example": { TXT: ["v=DMARC1; p=reject; rua=mailto:dmarc@bank.example"] },
  "mx1.bank.example": { A: ["203.0.113.20"] },
  "s1._domainkey.bank.example": { TXT: ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="] },
};

export const isSample = (domain) => /(^|\.)(bakery|shop|bank)\.example$/.test(domain);

export async function sampleResolver(name, type) {
  const records = DATA[name.toLowerCase()];
  return { status: records ? "ok" : "none", answers: records?.[type] ?? [] };
}
