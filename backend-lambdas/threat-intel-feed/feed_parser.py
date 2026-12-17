"""
RSS 2.0 parser for threat-intel feeds.

Pure functions, no I/O: bytes in, list of normalized item dicts out. The
fetcher (handler.py) owns network and storage.

Security posture (feed content is untrusted input):
  - XML is parsed ONLY through defusedxml with DTDs forbidden, which
    rejects entity-expansion ("billion laughs"), external entities (XXE)
    and external DTD retrieval. xml.etree is never called directly.
  - Payload size is capped before parsing.
  - HTML in <description> (usually CDATA) is reduced to plain text with
    html.parser; nothing is stored or served as markup, so the browser
    renders it as text and there is no HTML to sanitize downstream.
  - Links are kept only if they are absolute http(s) URLs.
  - Every string field is length-capped.

Normalization:
  - pubDate (RFC 822, e.g. "Wed, 16 Dec 2026 22:41:00 +0530") is converted
    to UTC and stored as ISO 8601 with a trailing "Z". The browser formats
    it in the viewer's local time zone.
  - guid is the dedupe key; when absent, the link is used instead.
  - CVE identifiers in title or description are extracted, upper-cased
    and de-duplicated, in order of first appearance.

NIST SP 800-53: SI-10 (information input validation), SI-3, SC-18.
"""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

MAX_FEED_BYTES = 2 * 1024 * 1024   # THN is ~60 KB; 2 MB is generous headroom
MAX_ITEMS = 100
MAX_TITLE = 300
MAX_SUMMARY = 1000
MAX_AUTHOR = 120
MAX_URL = 2048
MAX_GUID = 512
MAX_CVES = 25

# Per spec: CVE-20YY-N+. Word boundaries stop it matching inside longer tokens.
CVE_RE = re.compile(r"(?<![A-Za-z0-9-])CVE-20\d{2}-\d{4,7}(?!\d)", re.IGNORECASE)

_NS_DC = "{http://purl.org/dc/elements/1.1/}creator"
_WS_RE = re.compile(r"\s+")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class FeedParseError(Exception):
    """Feed could not be parsed safely (oversized, malformed, or hostile)."""


class _TextExtractor(HTMLParser):
    """Collect text content only; drop tags, comments, scripts and styles."""

    _SKIP = {"script", "style", "noscript", "template", "iframe", "object"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip_depth += 1
        elif tag in ("br", "p", "div", "li"):
            self._parts.append(" ")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data):
        if not self._skip_depth:
            self._parts.append(data)

    def text(self) -> str:
        return "".join(self._parts)


def _extract_text(raw: str) -> str:
    parser = _TextExtractor()
    try:
        parser.feed(raw)
        parser.close()
        return parser.text()
    except Exception:  # malformed markup: fall back to a blunt tag strip
        return re.sub(r"<[^>]*>", " ", raw)


def html_to_text(raw: str | None, limit: int) -> str:
    """Reduce an HTML fragment to whitespace-normalized plain text."""
    if not raw:
        return ""
    text = html.unescape(_extract_text(raw))  # entities double-encoded in CDATA
    # Markup that was entity-encoded ("&lt;script&gt;") only becomes tags
    # after unescaping: run the same extractor again so it is removed the
    # same way (script/style bodies dropped), then strip any stray brackets.
    if "<" in text:
        text = _extract_text(text)
        text = re.sub(r"<[^>]*>?", " ", text)
    text = _CTRL_RE.sub("", text)
    return _clip(_WS_RE.sub(" ", text).strip(), limit)


def _clip(s: str, limit: int) -> str:
    if len(s) <= limit:
        return s
    cut = s[: limit - 1].rsplit(" ", 1)[0]
    return (cut or s[: limit - 1]) + "…"


def _plain(raw: str | None, limit: int) -> str:
    if not raw:
        return ""
    return _clip(_WS_RE.sub(" ", _CTRL_RE.sub("", html.unescape(raw))).strip(), limit)


_AUTHOR_RE = re.compile(r"^\s*[^\s@()]+@[^\s()]+\s*\((?P<name>[^()]+)\)\s*$")
_EMAIL_RE = re.compile(r"[^\s@()<>]+@[^\s@()<>]+")


def author_name(raw: str | None) -> str:
    """RSS <author> is 'email (Name)'. Keep the name; never store the email."""
    text = _plain(raw, MAX_AUTHOR * 2)
    m = _AUTHOR_RE.match(text)
    if m:
        text = m.group("name")
    return _clip(_WS_RE.sub(" ", _EMAIL_RE.sub("", text)).strip(" ()"), MAX_AUTHOR)


def safe_url(raw: str | None) -> str | None:
    """Return the URL only if it is an absolute http(s) URL; else None."""
    if not raw:
        return None
    url = raw.strip()
    if len(url) > MAX_URL or _CTRL_RE.search(url) or " " in url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return url


def parse_pubdate(raw: str | None) -> str | None:
    """RFC 822 date -> ISO 8601 UTC ('2026-12-16T17:11:00Z'), or None."""
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:  # RFC 822 "-0000" / missing zone: treat as UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_cves(*texts: str) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in CVE_RE.findall(t or ""):
            seen.setdefault(m.upper(), None)
            if len(seen) >= MAX_CVES:
                return list(seen)
    return list(seen)


def _child_text(item, tag: str) -> str | None:
    el = item.find(tag)
    if el is None:
        return None
    return "".join(el.itertext())


def parse_rss(data: bytes) -> list[dict]:
    """Parse an RSS 2.0 document into normalized item dicts.

    Raises FeedParseError for oversized, malformed or hostile input.
    Items without a usable guid/link or title are skipped, not fatal.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise FeedParseError("feed body must be bytes")
    if len(data) > MAX_FEED_BYTES:
        raise FeedParseError(f"feed exceeds {MAX_FEED_BYTES} bytes")
    try:
        root = SafeET.fromstring(data, forbid_dtd=True, forbid_entities=True,
                                 forbid_external=True)
    except DefusedXmlException as e:
        raise FeedParseError(f"unsafe XML rejected: {type(e).__name__}") from e
    except SafeET.ParseError as e:
        raise FeedParseError(f"malformed XML: {e}") from e

    if root.tag != "rss":
        raise FeedParseError(f"not an RSS document (root <{root.tag}>)")
    channel = root.find("channel")
    if channel is None:
        raise FeedParseError("RSS document has no <channel>")

    items: list[dict] = []
    for item in channel.findall("item")[:MAX_ITEMS]:
        title = _plain(_child_text(item, "title"), MAX_TITLE)
        link = safe_url(_child_text(item, "link"))
        guid_raw = (_child_text(item, "guid") or "").strip()
        guid = _clip(guid_raw, MAX_GUID) if guid_raw else (link or "")
        if not title or not guid:
            continue
        summary = html_to_text(_child_text(item, "description"), MAX_SUMMARY)
        author = author_name(_child_text(item, "author") or _child_text(item, _NS_DC))
        items.append({
            "guid": guid,
            "title": title,
            "link": link,
            "summary": summary,
            "author": author or None,
            "published_at": parse_pubdate(_child_text(item, "pubDate")),
            "cves": extract_cves(title, summary),
        })
    return items
