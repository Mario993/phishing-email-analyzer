"""Turn findings into a verdict, a list of IOCs and human-readable reports."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from .checks import Finding, run_checks
from .parser import ParsedEmail, origin_ip

SUSPICIOUS_AT = 25
PHISHING_AT = 60


@dataclass
class Report:
    subject: str
    sender: str
    score: int
    verdict: str
    findings: list[Finding]
    iocs: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "sender": self.sender,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [asdict(f) for f in self.findings],
            "iocs": self.iocs,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


def verdict_for(score: int) -> str:
    if score >= PHISHING_AT:
        return "LIKELY PHISHING"
    if score >= SUSPICIOUS_AT:
        return "SUSPICIOUS"
    return "LIKELY LEGITIMATE"


def extract_iocs(email: ParsedEmail) -> dict[str, list[str]]:
    urls = sorted({link.url for link in email.links if urlparse(link.url).hostname})
    hosts = {urlparse(u).hostname.lower() for u in urls}
    domains = sorted(h for h in hosts if not h.replace(".", "").isdigit())
    senders = sorted({a for a in [email.from_addr, email.return_path, *email.reply_to] if a})
    ip = origin_ip(email.received)
    return {
        "sender_addresses": senders,
        "origin_ips": [ip] if ip else [],
        "urls": urls,
        "domains": domains,
        "attachment_sha256": [a.sha256 for a in email.attachments],
    }


def analyze(email: ParsedEmail) -> Report:
    findings = run_checks(email)
    score = min(sum(f.score for f in findings), 100)
    return Report(
        subject=email.subject,
        sender=f"{email.from_name} <{email.from_addr}>".strip(),
        score=score,
        verdict=verdict_for(score),
        findings=sorted(findings, key=lambda f: -f.score),
        iocs=extract_iocs(email),
    )


def to_text(report: Report) -> str:
    lines = [
        f"Subject : {report.subject}",
        f"From    : {report.sender}",
        f"Verdict : {report.verdict}  (risk score {report.score}/100)",
        "",
        "Findings:",
    ]
    if not report.findings:
        lines.append("  none")
    for f in report.findings:
        tag = f" [{f.mitre}]" if f.mitre else ""
        lines.append(f"  +{f.score:>2}  {f.title}{tag}")
        lines.append(f"        {f.detail}")
    lines += ["", "IOCs:"]
    for kind, values in report.iocs.items():
        for v in values:
            lines.append(f"  {kind:<18} {v}")
    return "\n".join(lines)


def to_markdown(report: Report) -> str:
    rows = "\n".join(
        f"| +{f.score} | {f.title} | {f.detail.replace('|', '/')} | {f.mitre or '-'} |" for f in report.findings
    ) or "| - | No findings | - | - |"
    iocs = "\n".join(f"- **{k}**: `{v}`" for k, vals in report.iocs.items() for v in vals) or "- none"
    return f"""# Phishing analysis report

**Subject:** {report.subject}
**From:** {report.sender}
**Verdict:** {report.verdict} (risk score {report.score}/100)

## Findings

| Score | Finding | Evidence | MITRE ATT&CK |
|---|---|---|---|
{rows}

## Indicators of compromise

{iocs}

## Recommended next steps

{_next_steps(report)}
"""


def _next_steps(report: Report) -> str:
    if report.verdict == "LIKELY PHISHING":
        return (
            "1. Block the sender domain and listed URLs/domains on the mail gateway and proxy.\n"
            "2. Search mailboxes for the same sender, subject or URLs and purge matching messages.\n"
            "3. Check proxy and sign-in logs for users who clicked or entered credentials; reset if needed.\n"
            "4. If an attachment was opened, isolate the host and hunt for the file hash with EDR."
        )
    if report.verdict == "SUSPICIOUS":
        return ("1. Have an analyst review the findings before release.\n"
                "2. Enrich the IOCs against threat intelligence before deciding.")
    return "No action needed. Release the message and close the ticket."
