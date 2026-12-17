"""
Tests for backend-lambdas/threat-intel-feed (parser, fetcher, store, API).

All fixtures below are synthetic. No real articles are stored in the repo.
The live-feed test is opt-in:  THREAT_INTEL_LIVE=1 pytest -m network
"""

import io
import os
import urllib.error
from email.message import Message

import pytest
from botocore.exceptions import ClientError

import api
import feed_parser
import fetcher
import store
from feed_parser import FeedParseError, parse_rss
from feeds import FEEDS, FEEDS_BY_ID

THN = FEEDS_BY_ID["thehackernews"]
NOW = 1_797_552_000.0  # 2026-12-17T00:00:00Z


def rss(items_xml: str, prolog: str = "") -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?>{prolog}'
            '<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f"<channel><title>t</title>{items_xml}</channel></rss>").encode()


def item(guid="g-1", title="Title", desc="Body", date="Wed, 16 Dec 2026 22:41:00 +0530",
         link="https://example.test/a", author="info@example.test (Example Desk)"):
    parts = [f"<title>{title}</title>"]
    if link is not None:
        parts.append(f"<link>{link}</link>")
    if guid is not None:
        parts.append(f'<guid isPermaLink="false">{guid}</guid>')
    if desc is not None:
        parts.append(f"<description><![CDATA[{desc}]]></description>")
    if date is not None:
        parts.append(f"<pubDate>{date}</pubDate>")
    if author is not None:
        parts.append(f"<author>{author}</author>")
    parts.append('<enclosure url="https://img.example.test/x.jpg" type="image/jpeg" length="1"/>')
    return "<item>" + "".join(parts) + "</item>"


# ── Parser: fields, dates, HTML, CVEs ───────────────────────────────────────

class TestParser:
    def test_extracts_fields(self):
        [it] = parse_rss(rss(item()))
        assert it["guid"] == "g-1"
        assert it["title"] == "Title"
        assert it["link"] == "https://example.test/a"
        assert it["summary"] == "Body"
        assert it["author"] == "Example Desk"          # email dropped
        assert "@" not in it["author"]

    def test_plus_0530_converts_to_utc(self):
        [it] = parse_rss(rss(item(date="Wed, 16 Dec 2026 22:41:00 +0530")))
        assert it["published_at"] == "2026-12-16T17:11:00Z"

    def test_date_crossing_midnight_utc(self):
        [it] = parse_rss(rss(item(date="Thu, 17 Dec 2026 03:15:00 +0530")))
        assert it["published_at"] == "2026-12-16T21:45:00Z"

    def test_gmt_and_garbage_dates(self):
        [a, b] = parse_rss(rss(item(guid="a", date="Wed, 16 Dec 2026 10:00:00 GMT")
                               + item(guid="b", date="not a date")))
        assert a["published_at"] == "2026-12-16T10:00:00Z"
        assert b["published_at"] is None

    @pytest.mark.parametrize("payload", [
        "<script>alert(1)</script>Safe text",
        "<img src=x onerror=alert(1)>Safe text",
        "<style>body{}</style><b>Safe</b> text",
        "&lt;script&gt;alert(1)&lt;/script&gt;Safe text",
        "<a href=\"javascript:alert(1)\">Safe</a> text",
        "<iframe src=//evil></iframe>Safe text <!-- c -->",
    ])
    def test_html_reduced_to_safe_text(self, payload):
        [it] = parse_rss(rss(item(desc=payload)))
        s = it["summary"]
        assert "<" not in s and ">" not in s
        assert "alert" not in s and "javascript" not in s.lower()
        assert "Safe" in s and "text" in s

    def test_unclosed_and_broken_tags(self):
        [it] = parse_rss(rss(item(desc="<p>One <b>two <i>three</p></div></span> four")))
        assert it["summary"] == "One two three four"

    def test_summary_length_capped(self):
        [it] = parse_rss(rss(item(desc="word " * 2000)))
        assert len(it["summary"]) <= feed_parser.MAX_SUMMARY

    def test_cve_extraction(self):
        [it] = parse_rss(rss(item(
            title="Critical Vite bug CVE-2026-140097 exploited",
            desc="Also cve-2025-1234, CVE-2026-140097 again, and CVE-2024-21413. "
                 "Not XCVE-2026-9999 or CVE-1999-0001 or CVE-2026-12.")))
        assert it["cves"] == ["CVE-2026-140097", "CVE-2025-1234", "CVE-2024-21413"]

    def test_unsafe_links_dropped(self):
        [a, b] = parse_rss(rss(item(guid="a", link="javascript:alert(1)")
                               + item(guid="b", link="data:text/html,x")))
        assert a["link"] is None and b["link"] is None

    def test_guid_falls_back_to_link(self):
        [it] = parse_rss(rss(item(guid=None, link="https://example.test/p")))
        assert it["guid"] == "https://example.test/p"

    def test_item_without_guid_or_link_skipped(self):
        assert parse_rss(rss(item(guid=None, link=None))) == []

    def test_enclosure_ignored(self):
        [it] = parse_rss(rss(item()))
        assert not any("img.example" in str(v) for v in it.values())


# ── Parser: hostile / malformed input ───────────────────────────────────────

class TestParserRejects:
    def test_billion_laughs(self):
        prolog = ('<!DOCTYPE rss [<!ENTITY a "aaaaaaaaaa">'
                  '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>')
        with pytest.raises(FeedParseError, match="unsafe XML"):
            parse_rss(rss(item(title="&b;"), prolog=prolog))

    def test_xxe_external_entity(self):
        prolog = '<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        with pytest.raises(FeedParseError, match="unsafe XML"):
            parse_rss(rss(item(title="&x;"), prolog=prolog))

    def test_external_dtd(self):
        prolog = '<!DOCTYPE rss SYSTEM "http://evil.test/x.dtd">'
        with pytest.raises(FeedParseError, match="unsafe XML"):
            parse_rss(rss(item(), prolog=prolog))

    def test_oversized(self):
        with pytest.raises(FeedParseError, match="exceeds"):
            parse_rss(b" " * (feed_parser.MAX_FEED_BYTES + 1))

    @pytest.mark.parametrize("body", [b"<rss><channel>", b"", b"<html><body>x</body></html>",
                                      b"<rss version='2.0'></rss>", b"\xff\xfe garbage"])
    def test_malformed(self, body):
        with pytest.raises(FeedParseError):
            parse_rss(body)


# ── Fake DynamoDB table and HTTP opener ─────────────────────────────────────

class FakeTable:
    def __init__(self):
        self.rows = {}

    def put_item(self, Item, ConditionExpression=None):
        key = (Item["pk"], Item["sk"])
        if ConditionExpression == "attribute_not_exists(sk)" and key in self.rows:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")
        self.rows[key] = dict(Item)

    def get_item(self, Key, ConsistentRead=False):
        row = self.rows.get((Key["pk"], Key["sk"]))
        return {"Item": dict(row)} if row else {}

    def query(self, IndexName, KeyConditionExpression, ScanIndexForward, Limit):
        assert IndexName == store.PUBLISHED_INDEX
        pk = KeyConditionExpression._values[1]
        rows = [r for (p, _), r in self.rows.items() if p == pk and "published_at" in r]
        rows.sort(key=lambda r: r["published_at"], reverse=not ScanIndexForward)
        return {"Items": rows[:Limit]}

    def items(self):
        return [r for (_, sk), r in self.rows.items() if sk.startswith("ITEM#")]


class FakeResp(io.BytesIO):
    def __init__(self, body, headers=None):
        super().__init__(body)
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v


class FakeOpener:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, req, timeout):
        self.requests.append(req)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def dates(n):
    return [f"Wed, {d:02d} Dec 2026 10:00:00 +0530" for d in range(16, 16 - n, -1)]


FEED_BODY = rss("".join(item(guid=f"g-{i}", title=f"Story {i}", date=d)
                        for i, d in enumerate(dates(12))))


# ── Fetcher + store ─────────────────────────────────────────────────────────

class TestFetcher:
    def test_ingest_then_dedupe_by_guid(self):
        t = FakeTable()
        r1 = fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY, {"ETag": '"v1"'})))
        assert r1["outcome"] == "ok" and r1["new"] == 12 and r1["duplicate"] == 0
        later = NOW + 3600
        r2 = fetcher.process_feed(t, THN, later, FakeOpener(FakeResp(FEED_BODY)))
        assert r2["new"] == 0 and r2["duplicate"] == 12
        assert len(t.items()) == 12

    def test_ttl_is_published_plus_30_days(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY)))
        row = next(r for r in t.items() if r["guid"] == "g-0")
        assert row["published_at"] == "2026-12-16T04:30:00Z"
        assert row["expires_at"] == store.iso_to_epoch("2026-12-16T04:30:00Z") + 30 * 86400

    def test_items_older_than_30_days_not_stored(self):
        t = FakeTable()
        body = rss(item(guid="old", date="Mon, 02 Nov 2026 10:00:00 +0530")
                   + item(guid="new", date="Wed, 16 Dec 2026 10:00:00 +0530"))
        r = fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(body)))
        assert (r["new"], r["expired"]) == (1, 1)

    def test_rate_limited_within_hour(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY)))
        opener = FakeOpener()
        r = fetcher.process_feed(t, THN, NOW + 30 * 60, opener)
        assert r["outcome"] == "skipped_rate_limit" and opener.requests == []

    def test_conditional_get_304(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY, {
            "ETag": '"v1"', "Last-Modified": "Thu, 17 Dec 2026 15:07:21 GMT"})))
        opener = FakeOpener(urllib.error.HTTPError(THN["url"], 304, "Not Modified", Message(), None))
        r = fetcher.process_feed(t, THN, NOW + 3600, opener)
        assert r["outcome"] == "ok" and r["http_status"] == 304
        sent = opener.requests[0]
        assert sent.get_header("If-none-match") == '"v1"'
        assert sent.get_header("If-modified-since") == "Thu, 17 Dec 2026 15:07:21 GMT"

    @pytest.mark.parametrize("failure,code", [
        (urllib.error.URLError(OSError("dns")), "NETWORK_ERROR"),
        (urllib.error.HTTPError("u", 503, "down", Message(), None), "HTTP_ERROR"),
        (TimeoutError(), "TIMEOUT"),
        (fetcher.FetchError("REDIRECT_REFUSED", "HTTP 302"), "REDIRECT_REFUSED"),
    ])
    def test_fetch_failures_recorded_not_raised(self, failure, code):
        t = FakeTable()
        r = fetcher.process_feed(t, THN, NOW, FakeOpener(failure))
        assert r == {"feed": "thehackernews", "outcome": "error", "error": code}
        state = store.get_state(t, "thehackernews")
        assert state["last_status"] == "error" and state["consecutive_failures"] == 1

    def test_malformed_feed_recorded(self):
        t = FakeTable()
        r = fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(b"<html>oops")))
        assert r["error"] == "PARSE_ERROR"

    def test_failure_keeps_previous_items_and_success_time(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY)))
        fetcher.process_feed(t, THN, NOW + 3600, FakeOpener(urllib.error.URLError("x")))
        state = store.get_state(t, "thehackernews")
        assert state["last_success_at"] == store.now_iso(NOW)
        assert len(t.items()) == 12

    def test_redirects_refused_by_real_opener(self):
        with pytest.raises(fetcher.FetchError) as e:
            fetcher._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.test/")
        assert e.value.code == "REDIRECT_REFUSED"

    def test_host_allowlist_enforced(self):
        bad = dict(THN, url="https://evil.test/feed")
        with pytest.raises(fetcher.FetchError) as e:
            fetcher.fetch_feed(bad, opener=FakeOpener())
        assert e.value.code == "HOST_NOT_ALLOWED"

    def test_plain_http_refused(self):
        bad = dict(THN, url="http://feeds.feedburner.com/TheHackersNews")
        with pytest.raises(fetcher.FetchError):
            fetcher.fetch_feed(bad, opener=FakeOpener())

    def test_registry_is_https_and_allowlisted(self):
        assert FEEDS, "at least one feed configured"
        for f in FEEDS:
            assert f["url"].startswith("https://")
            assert f["url"].split("/")[2] in f["allowed_hosts"]


# ── API payload ─────────────────────────────────────────────────────────────

class TestApi:
    def test_payload_newest_first_and_plain(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY)))
        p = api.build_payload(t, NOW + 60)
        [f] = p["feeds"]
        assert f["status"] == "ok" and f["category"] == "threat-intel"
        times = [i["published_at"] for i in f["items"]]
        assert times == sorted(times, reverse=True) and len(times) == 12
        assert set(f["items"][0]) == {"id", "title", "link", "summary", "author",
                                      "published_at", "cves"}

    def test_never_fetched_is_unavailable(self):
        [f] = api.build_payload(FakeTable(), NOW)["feeds"]
        assert f["status"] == "unavailable" and f["items"] == []

    def test_error_and_stale_are_unavailable(self):
        assert api.feed_status({"last_status": "error", "last_success_at": store.now_iso(NOW)}, NOW) == "unavailable"
        ok = {"last_status": "ok", "last_success_at": store.now_iso(NOW)}
        assert api.feed_status(ok, NOW + 2 * 3600) == "ok"
        assert api.feed_status(ok, NOW + 4 * 3600) == "unavailable"

    def test_expired_rows_hidden_before_ttl_sweep(self):
        t = FakeTable()
        fetcher.process_feed(t, THN, NOW, FakeOpener(FakeResp(FEED_BODY)))
        [f] = api.build_payload(t, NOW + 40 * 86400)["feeds"]
        assert f["items"] == []

    def test_rejects_non_get(self):
        r = api.lambda_handler({"httpMethod": "POST", "headers": {}}, None)
        assert r["statusCode"] == 405

    def test_rejects_missing_token(self):
        r = api.lambda_handler({"httpMethod": "GET", "headers": {}}, None)
        assert r["statusCode"] == 401


# ── Live feed (opt-in) ──────────────────────────────────────────────────────

@pytest.mark.network
@pytest.mark.skipif(os.environ.get("THREAT_INTEL_LIVE") != "1",
                    reason="set THREAT_INTEL_LIVE=1 to hit the live feed")
def test_live_feed_parses():
    resp = fetcher.fetch_feed(THN)
    assert resp["status"] == 200
    items = parse_rss(resp["body"])
    assert len(items) >= 10
    assert len({i["guid"] for i in items}) == len(items)
    for i in items:
        assert i["published_at"] and i["published_at"].endswith("Z")
        assert "<" not in i["summary"] and "<" not in i["title"]
        assert i["link"] and i["link"].startswith("https://")
        assert i["author"] is None or "@" not in i["author"]
