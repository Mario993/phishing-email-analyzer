"""Phishing checks. Each check looks at one aspect of the e-mail and returns findings with a score."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .parser import ParsedEmail, domain_of

# Brands that are commonly impersonated. Extend this list for your own organisation.
PROTECTED_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com"],
    "paypal": ["paypal.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "dhl": ["dhl.com"],
    "spotify": ["spotify.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com"],
    "netflix": ["netflix.com"],
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "support"}
RISKY_EXTENSIONS = {
    "exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "lnk",
    "iso", "img", "vhd", "html", "htm", "svg", "one", "docm", "xlsm", "pptm", "jar", "msi",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar"}
URGENCY_WORDS = [
    "urgent", "immediately", "suspended", "verify your", "unusual activity", "password expires",
    "action required", "final notice", "within 24 hours", "account will be", "confirm your identity",
    "invoice", "payment failed", "unlock",
]
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a"})


@dataclass
class Finding:
    check: str
    title: str
    detail: str
    score: int
    mitre: str = ""


def _registered_domain(host: str) -> str:
    """Very small approximation of the registrable domain (last two labels)."""
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the impersonated brand if `domain` looks like, but is not, a protected brand domain."""
    if not domain:
        return None
    reg = _registered_domain(domain)
    label = reg.split(".")[0]
    normalised = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand, legit in PROTECTED_BRANDS.items():
        if reg in legit:
            return None
        if brand in normalised and normalised != brand:
            return brand  # e.g. microsoft-support, paypal-secure
        if normalised == brand or _levenshtein(normalised, brand) <= 1 and len(brand) > 4:
            return brand  # e.g. rnicrosoft, paypa1, micros0ft
    return None


def check_authentication(email: ParsedEmail) -> list[Finding]:
    findings = []
    results = email.auth_results.lower()
    if not results:
        return [Finding("auth", "No Authentication-Results header",
                        "Cannot confirm SPF, DKIM or DMARC for this message.", 10)]
    for mech, weight in (("spf", 20), ("dkim", 20), ("dmarc", 30)):
        match = re.search(rf"{mech}=(\w+)", results)
        if match and match.group(1) in {"fail", "softfail", "none", "permerror", "temperror"}:
            findings.append(Finding("auth", f"{mech.upper()} {match.group(1)}",
                                    f"{mech.upper()} did not pass for {email.from_domain}.", weight))
    return findings


def check_sender(email: ParsedEmail) -> list[Finding]:
    findings = []
    from_dom = email.from_domain
    for reply in email.reply_to:
        if _registered_domain(domain_of(reply)) != _registered_domain(from_dom):
            findings.append(Finding("sender", "Reply-To differs from From",
                                    f"Replies go to {reply}, not {email.from_addr}.", 20))
    if email.return_path and _registered_domain(domain_of(email.return_path)) != _registered_domain(from_dom):
        findings.append(Finding("sender", "Return-Path differs from From",
                                f"Bounce address {email.return_path} does not match {from_dom}.", 10))
    brand = lookalike_brand(from_dom)
    if brand:
        findings.append(Finding("sender", "Lookalike sender domain",
                                f"{from_dom} imitates the {brand} brand.", 35, "T1566"))
    name = email.from_name.lower()
    for b, legit in PROTECTED_BRANDS.items():
        if b in name and _registered_domain(from_dom) not in legit and not brand:
            findings.append(Finding("sender", "Display name impersonation",
                                    f'Display name "{email.from_name}" uses {b}, but sender is {from_dom}.', 25, "T1566"))
            break
    return findings


def check_links(email: ParsedEmail) -> list[Finding]:
    findings = []
    for link in email.links:
        parsed = urlparse(link.url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        reasons = []
        try:
            ipaddress.ip_address(host)
            reasons.append(("Link points to a raw IP address", 20))
        except ValueError:
            pass
        if host.startswith("xn--") or ".xn--" in host:
            reasons.append(("Punycode (internationalised) domain", 20))
        if _registered_domain(host) in URL_SHORTENERS:
            reasons.append(("URL shortener hides the real destination", 10))
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            reasons.append((f"Suspicious top-level domain .{host.rsplit('.', 1)[-1]}", 10))
        if "@" in parsed.netloc:
            reasons.append(("'@' in URL hides the real host", 25))
        if lookalike_brand(host):
            reasons.append((f"Lookalike of {lookalike_brand(host)}", 30))
        if parsed.scheme == "http":
            reasons.append(("Unencrypted http link", 5))
        shown = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", link.text.lower())
        if link.source == "html" and shown and _registered_domain(shown.group(1)) != _registered_domain(host):
            reasons.append((f'Link text shows "{shown.group(1)}" but goes to {host}', 30))
        for reason, score in reasons:
            findings.append(Finding("links", reason, link.url, score, "T1566.002"))
    return findings


def check_attachments(email: ParsedEmail) -> list[Finding]:
    findings = []
    for att in email.attachments:
        name = att.filename.lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in RISKY_EXTENSIONS:
            findings.append(Finding("attachments", f"Risky attachment type .{ext}",
                                    f"{att.filename} (sha256 {att.sha256[:16]}...)", 35, "T1566.001"))
        elif ext in ARCHIVE_EXTENSIONS:
            findings.append(Finding("attachments", f"Archive attachment .{ext}",
                                    f"{att.filename} may hide an executable.", 15, "T1566.001"))
        if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}:
            findings.append(Finding("attachments", "Double file extension",
                                    f"{att.filename} pretends to be a .{parts[-2]} file.", 30, "T1036.007"))
    return findings


def check_content(email: ParsedEmail) -> list[Finding]:
    text = f"{email.subject} {email.text_body} {email.html_body}".lower()
    hits = sorted({w for w in URGENCY_WORDS if w in text})
    if not hits:
        return []
    score = min(5 * len(hits), 20)
    return [Finding("content", "Urgency / pressure language", ", ".join(hits), score)]


ALL_CHECKS = [check_authentication, check_sender, check_links, check_attachments, check_content]


def run_checks(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(email))
    return findings
