import { makeResolver } from "./dns.js";
import { examine, readDomain } from "./judge.js";
import { isSample, sampleResolver } from "./samples.js";
import { checkHost } from "./spf.js";
import { parseAddress } from "./address.js";
import { ADVICE, NOT_COVERED, RESULT, VERDICT } from "./text.js";

const $ = (id) => document.getElementById(id);
const live = makeResolver();
const resolverFor = (domain) => (isSample(domain) ? sampleResolver : live);
let current = null;
let asked = 0;

function make(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

async function check(text) {
  const domain = readDomain(text);
  const mine = ++asked;
  $("domain").setCustomValidity(domain ? "" : "Write a domain such as your-company.com");
  if (!domain) return void $("domain").reportValidity();
  document.body.setAttribute("aria-busy", "true");
  const report = await examine(resolverFor(domain), domain);
  if (mine !== asked) return; // another domain was asked for in the meantime
  document.body.removeAttribute("aria-busy");
  current = domain;
  show(report);
}

function show(report) {
  const { domain } = report;
  const kind = report.missing && !report.noAnswer ? "missing" : report.verdict;
  const words = VERDICT[kind];
  $("report").hidden = false;
  $("from").textContent = `accounts@${domain}`;
  $("stamp").textContent = words.stamp;
  $("stamp").className = `stamp ${kind}`;
  void $("stamp").offsetWidth;
  $("stamp").classList.add("fresh");
  $("title").textContent = words.title(domain);
  $("text").textContent = words.text;
  $("not-covered").textContent = kind === "missing" || kind === "unknown" ? "" : NOT_COVERED;
  $("answer").textContent = "";
  const usable = kind !== "missing" && kind !== "unknown";
  for (const id of ["advice", "records", "server"]) $(id).hidden = !usable;
  if (usable) {
    showAdvice(report);
    showFound(report);
  }
}

function showAdvice({ advice, domain }) {
  if (!advice.length) {
    $("advice").replaceChildren(make("h2", "", "Nothing to change"),
      make("p", "", "SPF, DKIM and DMARC say what they should. Look at the reports from time to time."));
    return;
  }
  $("advice").replaceChildren(make("h2", "", "What to change, in this order"),
    make("ol", "", ...advice.map((a) => {
      const [title, why, what, record] = ADVICE[a.id](a, domain);
      return make("li", "", make("h3", "", title), make("p", "", why), make("p", "", what), record ? make("pre", "", record) : null);
    })));
}

function showFound({ spf, dmarc, keys, receives, domain }) {
  const count = spf.addresses;
  const spfNode = make("div", "record", make("h3", "", "SPF: which servers may send"),
    spf.root.record === null ? make("p", "", "No record.") : tree(spf.root),
    spf.root.record === null ? null : make("p", spf.lookups > 10 ? "bad" : "",
      `${spf.lookups} of 10 DNS lookups. Up to ${count.toLocaleString("en")} IPv4 ${count === 1n ? "address" : "addresses"} may send.`));

  const dmarcNode = make("div", "record", make("h3", "", "DMARC: what happens to the others"),
    dmarc.record ? make("code", "", dmarc.record.text) : make("p", "", "No record."),
    dmarc.record && dmarc.at !== domain ? make("p", "", `Taken from ${dmarc.at}, because ${domain} has none of its own.`) : null);

  const live = keys.filter((k) => !k.revoked);
  const dkimNode = make("div", "record", make("h3", "", "DKIM: the signature on real letters"),
    make("p", "", live.length
      ? live.map((k) => `${k.selector} (${k.type}${k.bits ? `, ${k.bits} bits` : ""})`).join(", ")
      : "No key under the usual names."));
  $("found").replaceChildren(dmarcNode, spfNode, dkimNode,
    make("div", "record", make("h3", "", "Mail server"), make("p", "", receives ? "The domain receives mail." : "The domain receives no mail.")));
}

function tree(node) {
  const line = (n) => make("li", "", n.via ? make("b", "", `${n.via === "redirect" ? "continues at" : "includes"} ${n.domain}`) : null,
    n.record ? make("code", "", n.record) : null, n.problem ? make("p", "bad", n.problem) : null,
    n.children.length ? make("ul", "", ...n.children.map(line)) : null);
  return make("ul", "tree", line(node));
}

$("ask").addEventListener("submit", (event) => {
  event.preventDefault();
  check($("domain").value);
});
$("domain").addEventListener("input", () => $("domain").setCustomValidity(""));
document.querySelectorAll("[data-sample]").forEach((button) =>
  button.addEventListener("click", () => {
    $("domain").value = button.dataset.sample;
    check(button.dataset.sample);
  }));
$("ip").addEventListener("input", () => $("ip").setCustomValidity(""));
$("try").addEventListener("submit", async (event) => {
  event.preventDefault();
  const ip = $("ip").value.trim();
  $("ip").setCustomValidity(parseAddress(ip) ? "" : "Write an IP address such as 192.0.2.10");
  if (!parseAddress(ip)) return void $("ip").reportValidity();
  const { result, why, path } = await checkHost({ ip, sender: `postmaster@${current}`, resolve: resolverFor(current) });
  const by = result === "pass" || result === "fail" || result === "softfail"
    ? ` Decided by ${why}${path.length ? `, reached through ${[...path].reverse().join(" and ")}` : ""}.`
    : result === "permerror" ? ` ${why[0].toUpperCase()}${why.slice(1)}.` : "";
  $("answer").textContent = RESULT[result] + by;
});

$("domain").value = "shop.example";
check("shop.example");
