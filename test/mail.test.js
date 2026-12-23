import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { parseAddress, inNetwork } from "../site/address.js";
import { findDmarc, inEffect, parseDkim, parseDmarc, rsaBits } from "../site/dmarc.js";
import { joinText, makeResolver, readAnswer } from "../site/dns.js";
import { examine, readDomain } from "../site/judge.js";
import { sampleResolver } from "../site/samples.js";
import { survey } from "../site/spf.js";
import { ADVICE, VERDICT } from "../site/text.js";

/** { name: { TXT: [...] } }; the value "error" stands for a server that does not answer. */
const dns = (data) => async (name, type) => {
  const records = data[name.toLowerCase()];
  if (records === "error") return { status: "error", answers: [] };
  return { status: records ? "ok" : "none", answers: records?.[type] ?? [] };
};
const txt = (...lines) => ({ TXT: lines });

// ---- DMARC -----------------------------------------------------------------

test("what is a DMARC record, and what only looks like one", () => {
  assert.equal(parseDmarc("v=DMARC1; p=reject").p, "reject");
  assert.equal(parseDmarc("v=DMARC1;P=Reject ; sp = none").sp, "none");
  for (const text of ["v=dmarc1; p=reject", "p=reject; v=DMARC1", "v=DMARC10; p=reject", "v=spf1 -all", ""]) {
    assert.equal(parseDmarc(text), null, text);
  }
  assert.equal(parseDmarc("v=DMARC1; p=rejct").p, "none");
  assert.deepEqual(parseDmarc("v=DMARC1; p=none; pct=50; ri=1").problems.map((p) => p.name), ["pct", "ri"]);
  assert.ok(parseDmarc("v=DMARC1; p=none; rua=mailto:a@b.example").reports);
  assert.ok(!parseDmarc("v=DMARC1; p=none; rua=a@b.example").reports);
});

test("a subdomain takes the policy of its organisation", async () => {
  const zone = dns({ "_dmarc.a.example": txt("v=DMARC1; p=reject; sp=quarantine") });
  const found = await findDmarc(zone, "x.y.a.example");
  assert.deepEqual([found.at, found.policy], ["a.example", "quarantine"]);
  assert.equal((await findDmarc(zone, "a.example")).policy, "reject");
});

test("the walk up the names: the highest record counts, psd=n ends it", async () => {
  const records = { "_dmarc.b.a.example": txt("v=DMARC1; p=none"), "_dmarc.a.example": txt("v=DMARC1; p=reject") };
  assert.equal((await findDmarc(dns(records), "c.b.a.example")).at, "a.example");
  records["_dmarc.b.a.example"] = txt("v=DMARC1; p=none; psd=n");
  assert.equal((await findDmarc(dns(records), "c.b.a.example")).at, "b.a.example");
});

test("eight questions at most for a very long name", async () => {
  const asked = [];
  await findDmarc(async (name) => (asked.push(name), { status: "none", answers: [] }), "a.b.c.d.e.f.g.h.i.j.mail.example.com");
  assert.equal(asked.length, 8);
  assert.equal(asked[1], "_dmarc.h.i.j.mail.example.com".replace("_dmarc.", "_dmarc.g."));
});

test("two records are none, and an error is no record that is missing", async () => {
  const two = await findDmarc(dns({ "_dmarc.a.example": txt("v=DMARC1; p=reject", "v=DMARC1; p=none") }), "a.example");
  assert.ok(two.many && two.record === null);
  assert.ok((await findDmarc(dns({ "_dmarc.a.example": "error" }), "a.example")).error);
});

test("t=y takes one step back", () => {
  assert.deepEqual(["reject", "quarantine", "none"].map((p) => inEffect(p, true)), ["quarantine", "none", "none"]);
});

// ---- DKIM ------------------------------------------------------------------

test("the length of real RSA keys, in both ways of writing them", () => {
  for (const bits of [512, 1024, 2048, 4096]) {
    for (const type of ["spki", "pkcs1"]) {
      const { publicKey } = generateKeyPairSync("rsa", { modulusLength: bits });
      assert.equal(rsaBits(publicKey.export({ type, format: "der" }).toString("base64")), bits);
    }
  }
  for (const junk of ["", "!!", "AAAA", "MIGf", "MA==", "MIIB"]) assert.equal(rsaBits(junk), null, junk);
});

test("DKIM keys", () => {
  assert.ok(parseDkim("v=DKIM1; p=").revoked);
  assert.equal(parseDkim("v=spf1 -all"), null);
  assert.ok(parseDkim("k=rsa; t=y:s; p=AAAA").testing);
  assert.equal(parseDkim("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=").bits, null);
});

// ---- SPF as a whole --------------------------------------------------------

test("lookups and addresses are added up over includes", async () => {
  const found = await survey(sampleResolver, "shop.example");
  assert.equal(found.lookups, 11);
  assert.equal(found.addresses, 1n + 0n + 256n + 128n + 128n + 128n + 128n + 1n + 1n);
  assert.equal(found.root.all, "softfail");
  assert.deepEqual(found.root.children.map((c) => c.domain), ["_spf.post.example", "letters.example", "tickets.example"]);
});

test("records that include themselves or each other come to an end", async () => {
  const zone = dns({ "a.example": txt("v=spf1 include:a.example include:b.example ~all"), "b.example": txt("v=spf1 include:a.example include:b.example ~all") });
  assert.ok((await survey(zone, "a.example")).lookups > 10);
});

test("a redirect brings its own end", async () => {
  const zone = dns({ "a.example": txt("v=spf1 redirect=b.example"), "b.example": txt("v=spf1 ip4:192.0.2.0/30 -all") });
  const found = await survey(zone, "a.example");
  assert.deepEqual([found.root.all, found.addresses, found.lookups], ["fail", 4n, 1]);
});

// ---- the verdict -----------------------------------------------------------

const MX = { MX: ["mx.a.example"] };
const cases = [
  ["nothing at all", {}, "delivered", ["spf-missing", "dmarc-missing", "dkim-unseen"]],
  ["SPF alone does not protect the visible sender", { spf: "v=spf1 -all" }, "delivered", ["dmarc-missing", "dkim-unseen"]],
  ["only watching", { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=none; rua=mailto:d@a.example" }, "delivered", ["dmarc-none", "dkim-unseen"]],
  ["to the spam folder", { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=quarantine; rua=mailto:d@a.example" }, "spam", ["dmarc-quarantine", "dkim-unseen"]],
  ["old tags come last", { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:d@a.example" }, "spam", ["dmarc-quarantine", "dkim-unseen", "dmarc-old-tag"]],
  ["refused", { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject; rua=mailto:d@a.example" }, "refused", ["dkim-unseen"]],
  ["+all opens even p=reject", { spf: "v=spf1 +all", dmarc: "v=DMARC1; p=reject; rua=mailto:d@a.example" }, "delivered", ["spf-open", "dkim-unseen"]],
  ["a test is a test", { spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject; t=y; rua=mailto:d@a.example" }, "spam", ["dmarc-testing", "dkim-unseen"]],
  ["broken SPF", { spf: "v=spf1 ipv4:192.0.2.1 -all", dmarc: "v=DMARC1; p=reject; sp=none; rua=mailto:d@a.example" }, "refused", ["spf-broken", "dmarc-subdomains", "dkim-unseen"]],
  ["a broken include", { spf: "v=spf1 include:gone.example -all", dmarc: "v=DMARC1; p=reject" }, "refused", ["spf-include", "dmarc-no-reports", "dkim-unseen"]],
];
for (const [name, { spf, dmarc }, verdict, advice] of cases) {
  test(name, async () => {
    const zone = { "a.example": { ...MX, TXT: ["some other text", ...(spf ? [spf] : [])] } };
    if (dmarc) zone["_dmarc.a.example"] = txt(dmarc);
    const report = await examine(dns(zone), "a.example");
    assert.equal(report.verdict, verdict);
    assert.deepEqual(report.advice.map((a) => a.id), advice);
    for (const a of report.advice) {
      const [title, why, what] = ADVICE[a.id](a, "a.example");
      assert.ok(title && why && what && !`${title}${why}${what}`.includes("undefined"), a.id);
    }
  });
}

test("a domain without mail gets the short way", async () => {
  const report = await examine(dns({ "a.example": { MX: ["."] } }), "a.example");
  assert.deepEqual(report.advice.map((a) => a.id), ["spf-parked", "dmarc-parked"]);
});

test("no answer is not taken for no record", async () => {
  const report = await examine(dns({ "a.example": MX, "_dmarc.a.example": "error" }), "a.example");
  assert.deepEqual([report.verdict, report.advice], ["unknown", []]);
  assert.ok((await examine(dns({}), "a.example")).missing);
});

test("the examples of the page show the three stamps they promise", async () => {
  const verdict = async (d) => (await examine(sampleResolver, d)).verdict;
  assert.deepEqual([await verdict("bakery.example"), await verdict("shop.example"), await verdict("bank.example")], ["delivered", "delivered", "refused"]);
  assert.deepEqual((await examine(sampleResolver, "bank.example")).advice, []);
  assert.deepEqual(Object.keys(VERDICT).sort(), ["delivered", "missing", "refused", "spam", "unknown"]);
});

// ---- input and DNS over HTTPS ----------------------------------------------

test("what people type", () => {
  for (const text of ["a.example", " A.example. ", "info@a.example", "https://a.example/x?y", "a.example:8080", "mailto:x@a.example"]) {
    assert.equal(readDomain(text), "a.example", text);
  }
  assert.equal(readDomain("fırın.example"), "xn--frn-juab.example");
  for (const text of ["", "localhost", "192.0.2.1", "a b", "<img>", "a..b", "-", "@"]) assert.equal(readDomain(text), null, text);
});

test("answers of DNS over HTTPS", () => {
  assert.equal(joinText('"v=spf1 inc" "lude:x.example -all"'), "v=spf1 include:x.example -all");
  assert.equal(joinText('"a\\"b\\\\c\\059"'), 'a"b\\c;');
  assert.equal(joinText("plain"), "plain");
  assert.deepEqual(readAnswer({ Status: 3 }, "TXT"), { status: "none", answers: [] });
  assert.equal(readAnswer({ Status: 2 }, "TXT").status, "error");
  const body = { Status: 0, Answer: [{ type: 5, data: "b.example." }, { type: 15, data: "10 mx.b.example." }, { type: 15, data: "0 ." }] };
  assert.deepEqual(readAnswer(body, "MX").answers, ["mx.b.example", "."]);
});

test("the second server is asked when the first fails, and nothing is asked twice", async () => {
  const asked = [];
  const resolve = makeResolver(async (url) => {
    asked.push(url);
    if (url.includes("cloudflare")) throw new Error("blocked");
    return { ok: true, json: async () => ({ Status: 0, Answer: [{ type: 1, data: "192.0.2.1" }] }) };
  });
  assert.deepEqual((await resolve("a.example", "A")).answers, ["192.0.2.1"]);
  await resolve("A.example", "A");
  assert.equal(asked.length, 2);
  assert.equal((await makeResolver(async () => ({ ok: false }))("a.example", "A")).status, "error");
});

test("addresses", () => {
  assert.equal(parseAddress("::ffff:192.0.2.1").version, 4);
  for (const text of ["256.1.1.1", "1.2.3", "01.2.3.4", "1::2::3", "1:2:3:4:5:6:7:8:9", "12345::", "", "::g"]) assert.equal(parseAddress(text), null, text);
  const a = parseAddress("2001:db8::1");
  assert.ok(inNetwork(a.value, parseAddress("2001:db8::").value, 32, 6) && inNetwork(a.value, 0n, 0, 6));
});
