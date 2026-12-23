# ✉️ MailSeal

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/mailseal/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/mailseal/actions/workflows/tests.yml)
![dependencies](https://img.shields.io/badge/dependencies-none-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**Can a stranger send e-mail in the name of your domain?** Enter it and see.

### [Open MailSeal →](https://cagri-yalcin.github.io/mailseal/)

"Our bank account has changed, please pay to this one": such letters work because anybody can write any
sender into an e-mail. Three records in DNS decide whether receivers believe it: SPF, DKIM and DMARC.
Many domains have one of them and are still open, because only DMARC looks at the sender a reader sees.

![A forged letter from accounts@shop.example with an airmail border, stamped "Delivered", and the heading "Yes. A stranger can write as shop.example."](docs/screenshot.png)

*An invented domain. It has SPF and DMARC, and a forged letter arrives all the same.*

## What it tells you

- **One verdict:** a forged letter is delivered, goes to the spam folder, or is refused.
- **What to change, in order,** with the record to copy. Never straight to `p=reject`: that would stop letters of
  your own that nobody knew about.
- **What you cannot see in the record itself:** every include followed to its end, how many DNS lookups it costs
  (after ten, receivers give up), and how many addresses may send for you.
- **Quiet mistakes:** `+all`, which opens even `p=reject`; two records, which count as none; a broken include
  that spoils your own record; short DKIM keys; tags such as `pct` that no longer mean anything.
- **May this server send for you?** Enter an IP address and see which line decides.

## Is it right?

SPF is a small language with macros, limits and many corner cases. The standard has a test suite, and
**all 203 cases of it pass** ([`test/rfc7208`](test/rfc7208), from openspf.org, with its licence). DMARC follows
[RFC 9989](https://www.rfc-editor.org/rfc/rfc9989), which replaced RFC 7489 in May 2026: the organisation is found
by walking up the names and not with a list of suffixes, and `t=y` took the place of `pct`.

```bash
npm test                                     # 230 tests, no installation needed
pip install playwright && playwright install chromium
python scripts/page_check.py                 # the page in a browser, with hostile DNS answers
```

## Limits

- The verdict says what your records ask for. Receivers decide for themselves; the large ones follow DMARC,
  small ones may not. Spam filters work on top of it.
- **DKIM keys cannot be listed.** The usual names are tried. Not finding one proves nothing, and the page says so.
- A domain that only looks like yours is another domain. No record can stop it.
- The count of addresses adds up networks; when two overlap, the addresses in both are counted twice.
- A browser cannot ask DNS. The names you enter go to Cloudflare's public DNS service, or to Google's when that one
  does not answer. The examples ask nobody.

Developed with Claude (AI); every claim above is backed by a test or by a command you can run.

## License

MIT. The test suite of RFC 7208 is under its own BSD licence, the font Zilla Slab under the SIL Open Font License.
