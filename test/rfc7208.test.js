// The test suite that belongs to RFC 7208 (openspf.org, release 2014.04), all of it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkHost } from "../site/spf.js";

const suite = JSON.parse(readFileSync(new URL("./rfc7208/tests.json", import.meta.url), "utf8"));

/** The zone format of the suite: "TIMEOUT", {SPF: ...} which counts as TXT unless one is there. */
export function zone(data) {
  const names = new Map(Object.entries(data).map(([name, records]) => [name.toLowerCase().replace(/\.$/, ""), records]));
  return async (name, type, depth = 0) => {
    const records = names.get(name.toLowerCase().replace(/\.$/, ""));
    if (!records) return { status: "none", answers: [] };
    const hasTxt = records.some((r) => typeof r === "object" && "TXT" in r);
    const answers = [];
    for (const record of records) {
      if (record === "TIMEOUT") {
        if (answers.length) break;
        return { status: "error", answers: [] };
      }
      for (let [kind, value] of Object.entries(record)) {
        if (value === "TIMEOUT" && (kind === type || (kind === "SPF" && type === "TXT"))) return { status: "error", answers: [] };
        if (kind === "SPF") kind = hasTxt ? "" : "TXT";
        if (kind === "CNAME" && type !== "CNAME" && depth < 5) return zone(data)(value, type, depth + 1);
        if (kind !== type || value === "NONE") continue;
        if (type === "TXT") answers.push(Array.isArray(value) ? value.join("") : value);
        else if (type === "MX") answers.push(value[1]);
        else answers.push(value);
      }
    }
    return { status: "ok", answers };
  };
}

for (const { description, tests, zonedata } of suite) {
  for (const [name, t] of Object.entries(tests)) {
    test(`${description}: ${name}`, async () => {
      const found = await checkHost({
        ip: t.host, sender: t.mailfrom, helo: t.helo ?? "", resolve: zone(zonedata), receiver: "receiver.example",
      });
      assert.ok([t.result].flat().includes(found.result), `${found.result} (${found.why}), not ${t.result}`);
      if (t.explanation) {
        // The suite writes some addresses in another case than the test asks with.
        assert.equal((found.explanation ?? "DEFAULT").toLowerCase(), t.explanation.toLowerCase());
      };
    });
  }
}
