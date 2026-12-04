# Phishing Email Analyzer

![tests](https://github.com/Mario993/phishing-email-analyzer/actions/workflows/tests.yml/badge.svg)

A command-line tool for the first 10 minutes of a phishing investigation. Give it a reported `.eml` file and it tells you whether the message looks like phishing, **why**, and which indicators to block or hunt for.

Built to replace the manual header-reading, link-hovering and hash-copying that every SOC analyst does on reported e-mails.

```
$ phish-analyze samples/credential_harvest.eml

Subject : URGENT: Unusual activity - your account will be suspended
From    : Microsoft 365 Security <no-reply@micros0ft-security.top>
Verdict : LIKELY PHISHING  (risk score 100/100)

Findings:
  +35  Lookalike sender domain [T1566]
        micros0ft-security.top imitates the microsoft brand.
  +30  DMARC fail
        DMARC did not pass for micros0ft-security.top.
  +30  Link text shows "login.microsoftonline.com" but goes to login-microsoftonline.xn--80ak6aa92e.com [T1566.002]
  ...
IOCs:
  origin_ips         203.0.113.45
  urls               http://203.0.113.45/o365/login
  ...
```

## What it checks

| Area | Checks |
|---|---|
| Authentication | SPF, DKIM and DMARC results from `Authentication-Results`; missing header |
| Sender | Reply-To and Return-Path mismatches, lookalike domains (homoglyphs like `0`→`o`, `rn`→`m`, edit distance), display-name impersonation |
| Links | Anchor text that shows one domain but links to another, raw IP links, punycode, URL shorteners, suspicious TLDs, `@` tricks, plain http |
| Attachments | Risky types (`.exe`, `.js`, `.iso`, `.lnk`, `.html`, macro Office files...), archives, double extensions (`invoice.pdf.exe`), SHA-256 of every file |
| Content | Urgency and pressure language |

Each finding adds to a 0–100 risk score and, where it applies, is mapped to MITRE ATT&CK (T1566.001 spearphishing attachment, T1566.002 spearphishing link, T1036.007 double extension).

| Score | Verdict |
|---|---|
| 0–24 | LIKELY LEGITIMATE |
| 25–59 | SUSPICIOUS |
| 60–100 | LIKELY PHISHING |

## Install and run

No third-party dependencies, only the Python 3.10+ standard library.

```bash
git clone https://github.com/Mario993/phishing-email-analyzer.git
cd phishing-email-analyzer
pip install -e ".[dev]"

phish-analyze samples/*.eml                       # text report
phish-analyze ~/Downloads                          # every .eml file in a folder
phish-analyze suspicious.eml --json               # JSON for a SOAR / ticketing integration
phish-analyze suspicious.eml --markdown reports/  # Markdown report to attach to the case
phish-analyze inbox/*.eml --iocs iocs.txt         # all IOCs, one per line
phish-analyze reported.eml --fail-on phishing     # exit code 2 if phishing, for automation
```

## Works with ioc-enrichment-case-tracker

`--iocs` writes a plain list of indicators that can be fed straight into my [ioc-enrichment-case-tracker](https://github.com/Mario993/ioc-enrichment-case-tracker), which enriches them and opens an incident case with a handover note:

```bash
phish-analyze reported.eml --iocs iocs.txt
ioc-case new --title "Reported phishing: M365 credential harvest" --from iocs.txt
```

## Project layout

```
phish_analyzer/
  parser.py   # .eml -> structured object (headers, bodies, links, attachments + hashes)
  checks.py   # independent checks, each returning scored findings
  report.py   # score, verdict, IOC extraction, text / JSON / Markdown output
  cli.py      # command-line interface
samples/      # three fictional e-mails (legitimate, credential harvest, malicious attachment)
tests/        # pytest suite, run on every push by GitHub Actions
```

Adding a check means writing one function that takes a `ParsedEmail` and returns a list of `Finding` objects, then adding it to `ALL_CHECKS`.

## Limitations

- It reads the `Authentication-Results` header your mail gateway added; it does not redo SPF/DKIM lookups itself.
- Lookalike detection uses a small built-in brand list. Add your own organisation's domains to `PROTECTED_BRANDS`.
- It does not open links or detonate attachments. Use a sandbox for that.

## Notes

All sample e-mails are fictional and use documentation IP ranges (RFC 5737) and placeholder attachments. Built with AI-assisted development; design, testing and the detection logic were reviewed by me.

## License

MIT
