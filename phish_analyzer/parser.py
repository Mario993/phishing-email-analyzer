"""Parse a raw .eml file into a structured, analysis-friendly object."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

URL_RE = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s<>"'\)\]]+)""")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8")]


@dataclass
class Link:
    url: str
    text: str = ""          # visible anchor text (HTML only)
    source: str = "text"    # "text" or "html"


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    auth_results: str = ""
    received: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(address: str) -> str:
    """Return the lower-cased domain part of an e-mail address."""
    address = address.strip().strip("<>")
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


class _AnchorParser(HTMLParser):
    """Collect <a href> targets together with their visible text."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append(Link(url=self._href.strip(), text="".join(self._text).strip(), source="html"))
            self._href = None


def _decode_part(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)
    name, addr = parseaddr(str(msg.get("From", "")))
    parsed = ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_name=name,
        from_addr=addr.lower(),
        reply_to=[a.lower() for _, a in getaddresses(msg.get_all("Reply-To", [])) if a],
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        to=[a.lower() for _, a in getaddresses(msg.get_all("To", [])) if a],
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        auth_results=" ".join(str(h) for h in msg.get_all("Authentication-Results", [])),
        received=[str(h) for h in msg.get_all("Received", [])],
    )

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            parsed.attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=part.get_content_type(),
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        elif part.get_content_type() == "text/plain":
            parsed.text_body += _decode_part(part)
        elif part.get_content_type() == "text/html":
            parsed.html_body += _decode_part(part)

    seen: set[str] = set()
    if parsed.html_body:
        anchors = _AnchorParser()
        anchors.feed(parsed.html_body)
        for link in anchors.links:
            if link.url and link.url not in seen:
                seen.add(link.url)
                parsed.links.append(link)
    for url in URL_RE.findall(parsed.text_body):
        url = url.rstrip(".,;")
        if url not in seen:
            seen.add(url)
            parsed.links.append(Link(url=url))
    return parsed


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())


def origin_ip(received: list[str]) -> str:
    """Best-effort guess of the originating IP: the last public IP in the oldest Received header."""
    for header in reversed(received):
        for ip in IP_RE.findall(header):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr in net for net in INTERNAL_NETS):
                return ip
    return ""
