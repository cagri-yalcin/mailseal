// Every sentence of the page, apart from the logic.

export const VERDICT = {
  delivered: {
    stamp: "Delivered",
    title: (d) => `Yes. A stranger can write as ${d}.`,
    text: "Nothing tells the receiving server to refuse such a letter. A spam filter may still catch it, but not because of your records.",
  },
  spam: {
    stamp: "To spam",
    title: (d) => `Hardly. A letter forged as ${d} lands in the spam folder.`,
    text: "Your policy asks receivers to treat it with suspicion. Some readers do look into that folder.",
  },
  refused: {
    stamp: "Refused",
    title: (d) => `No. A letter forged as ${d} is sent back.`,
    text: "Your policy asks receivers to refuse it, and the large mail services do.",
  },
  unknown: {
    stamp: "No answer",
    title: () => "DNS did not answer, so there is no verdict.",
    text: "Try again in a moment. If it stays that way, the name servers of the domain have a problem.",
  },
  missing: {
    stamp: "Unknown",
    title: (d) => `${d} does not exist.`,
    text: "There is no such name in DNS. Is it written correctly?",
  },
};

export const NOT_COVERED =
  "A name that only looks like yours, such as a changed letter, is another domain. No record of yours can stop it.";

/** Every advice: what is wrong, why it matters, and what to publish. `d` is the domain. */
export const ADVICE = {
  "spf-open": () => ["Your SPF record lets everybody pass", "It ends in +all. That also makes DMARC pass for every sender in the world.", "Replace +all with -all."],
  "spf-missing": (_, d) => ["There is no SPF record", "Receivers cannot tell your mail server from any other.", `Ask your mail provider for the exact line. For Google Workspace, for example, it is a TXT record at ${d}:`, "v=spf1 include:_spf.google.com ~all"],
  "spf-parked": (_, d) => ["This domain sends no mail, and nothing says so", "Unused domains are popular with forgers, because nobody watches them.", `TXT record at ${d}:`, "v=spf1 -all"],
  "spf-broken": (a) => ["Your SPF record is broken", `${cap(a.why)}. Receivers treat a broken record as an error for every letter, yours included.`, "Correct the record."],
  "spf-include": (a) => ["Something your SPF record includes is broken", `${cap(a.why)}. That spoils your record as well.`, "Remove the entry, or ask the service it belongs to."],
  "spf-lookups": (a) => [`Your SPF record needs ${a.count} DNS lookups, and 10 are allowed`, "When a receiver has to follow it past the tenth, the result is an error, also for letters you really sent.", "Remove services you no longer use, or give a service a subdomain of its own."],
  "spf-neutral": () => ["Your SPF record says nothing about other servers", "It has no ~all or -all at the end.", "End it with ~all, or -all if you are sure that the list is complete."],
  "dmarc-many": () => ["There are two DMARC records", "Receivers then behave as if there were none.", "Delete one of them."],
  "dmarc-unreadable": (a) => ["There is a text at _dmarc, and it is no DMARC record", `It reads "${a.text.slice(0, 80)}". A record begins with v=DMARC1; exactly.`, "Correct it."],
  "dmarc-missing": (_, d) => ["There is no DMARC record", "DMARC is the only one of the three that looks at the sender your readers see.", `Start by watching. TXT record at _dmarc.${d}:`, `v=DMARC1; p=none; rua=mailto:dmarc@${d}`],
  "dmarc-parked": (_, d) => ["There is no DMARC record", "A domain without mail can refuse everything at once, there is nothing to break.", `TXT record at _dmarc.${d}:`, "v=DMARC1; p=reject"],
  "dmarc-none": (_, d) => ["Your DMARC policy only watches", "p=none asks receivers to do nothing. It is the right first step and the wrong last one.", "Read the reports until every service of yours passes. Then:", `v=DMARC1; p=quarantine; rua=mailto:dmarc@${d}`],
  "dmarc-none-blind": (_, d) => ["Your DMARC policy does nothing and nobody is told", "p=none only makes sense together with reports.", "Let them come to you:", `v=DMARC1; p=none; rua=mailto:dmarc@${d}`],
  "dmarc-quarantine": () => ["One step is left", "p=quarantine sends forged letters to the spam folder.", "When the reports show no letter of yours failing any more, change it to p=reject."],
  "dmarc-subdomains": (_, d) => ["Subdomains are left open", `sp=none allows forged letters from any name below ${d}, such as invoice.${d}.`, "Remove sp=none."],
  "dmarc-no-reports": (_, d) => ["No reports reach you", "You would not notice when a letter of yours is refused by mistake.", "Add to the DMARC record:", `rua=mailto:dmarc@${d}`],
  "dmarc-testing": (a) => ["Your policy is marked as a test", `With t=y, receivers act one step more gently than p=${a.policy} says.`, "Remove t=y when you are done testing."],
  "dmarc-no-policy": () => ["The DMARC record holds no policy", "Without p= it counts as p=none.", "Add p=."],
  "dmarc-bad-policy": (a) => [`${a.name ?? "p"}=${a.value} is no policy`, "Only none, quarantine and reject exist.", "Correct it."],
  "dmarc-old-tag": (a) => [`${a.name}=${a.value} no longer means anything`, "The new standard of May 2026 (RFC 9989) removed this tag." + (a.name === "pct" ? " A policy for a part of the mail does not exist any more." : ""), a.name === "pct" ? "Remove it. To try a policy out, there is t=y." : "Remove it."],
  "dkim-weak": (a) => [`The DKIM key ${a.selector} has only ${a.bits} bits`, "Such a key can be computed by a stranger, who can then sign in your name.", "Replace it today with 2048 bits."],
  "dkim-short": (a) => [`The DKIM key ${a.selector} has ${a.bits} bits`, "It still works, and 2048 bits have been the recommendation for years.", "Let your provider make a new one."],
  "dkim-testing": (a) => [`The DKIM key ${a.selector} is marked as a test`, "Receivers may ignore the signature.", "Remove t=y from the key record."],
  "dkim-unseen": () => ["No DKIM key was found", "That proves nothing: keys stand under names that cannot be listed, and only the usual ones were tried. A real letter tells you, in the line DKIM-Signature after s=.", "If your provider offers DKIM, switch it on. Without it, forwarded letters fail."],
};

const cap = (text) => text[0].toUpperCase() + text.slice(1);

export const RESULT = {
  pass: "Yes. This server may send for the domain.",
  fail: "No. The record forbids it.",
  softfail: "Probably not. The record says that this server should not.",
  neutral: "The record says nothing about this server.",
  none: "There is no SPF record.",
  permerror: "The record is broken, so no server gets a proper answer.",
  temperror: "DNS did not answer.",
};
