"""
BIS3 Defense - threat-intel feed fetcher (scheduled)

Invoked hourly by EventBridge (template.yaml). For each feed in feeds.py:
fetch over HTTPS, parse with defusedxml (feed_parser.py), and store new
items in DynamoDB deduplicated by guid (store.py). Not reachable from API
Gateway; it has no route and no user input.

Egress: this is the only component that contacts the external feed host.
It runs in the private subnets and leaves through the NAT gateway. A
failure of one feed is recorded in that feed's STATE row (the API then
reports it as "unavailable") and does not stop the other feeds.

Rate limiting: the schedule is rate(1 hour), matching the feed's
sy:updatePeriod=hourly / sy:updateFrequency=1. A feed fetched less than
MIN_INTERVAL_SECONDS ago is skipped, so manual or retried invocations
cannot hammer the source. Conditional GET (ETag / Last-Modified) avoids
re-downloading an unchanged feed.

Federal compliance:
  SC-7 / SC-7(4)  single controlled egress path (NAT), host allowlist,
                  redirects refused
  SA-9            external information service consumed server-side only
  SI-10           untrusted XML parsed with defusedxml, size-capped
  AU-2 / AU-12    structured log line per fetch outcome
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import boto3

import feed_parser
import store
from feeds import FEEDS

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

TIMEOUT_SECONDS = 10
MIN_INTERVAL_SECONDS = 55 * 60
USER_AGENT = "csrmfc-threat-intel-fetcher/1.0"


class FetchError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise FetchError("REDIRECT_REFUSED", f"HTTP {code}")


_OPENER = urllib.request.build_opener(_NoRedirect())


def fetch_feed(feed: dict, etag: str | None = None, last_modified: str | None = None,
               opener=None) -> dict:
    """Return {'status': 304} or {'status': 200, 'body', 'etag', 'last_modified'}."""
    url = feed["url"]
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in feed["allowed_hosts"]:
        raise FetchError("HOST_NOT_ALLOWED", parts.hostname or "")

    headers = {"User-Agent": USER_AGENT,
               "Accept": "application/rss+xml, application/xml;q=0.9, text/xml;q=0.8"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    req = urllib.request.Request(url, headers=headers, method="GET")

    try:
        with (opener or _OPENER).open(req, timeout=TIMEOUT_SECONDS) as resp:
            body = resp.read(feed_parser.MAX_FEED_BYTES + 1)
            if len(body) > feed_parser.MAX_FEED_BYTES:
                raise FetchError("TOO_LARGE")
            return {"status": 200, "body": body,
                    "etag": resp.headers.get("ETag"),
                    "last_modified": resp.headers.get("Last-Modified")}
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return {"status": 304}
        raise FetchError("HTTP_ERROR", str(e.code)) from None
    except urllib.error.URLError as e:
        raise FetchError("NETWORK_ERROR", type(e.reason).__name__) from None
    except TimeoutError:
        raise FetchError("TIMEOUT") from None


def process_feed(table, feed: dict, now: float, opener=None) -> dict:
    state = store.get_state(table, feed["id"])
    last_attempt = state.get("last_attempt_epoch")
    if last_attempt is not None and now - float(last_attempt) < MIN_INTERVAL_SECONDS:
        return {"feed": feed["id"], "outcome": "skipped_rate_limit"}

    new_state = {
        "label": feed["label"],
        "category": feed["category"],
        "last_attempt_at": store.now_iso(now),
        "last_attempt_epoch": int(now),
        "last_success_at": state.get("last_success_at"),
        "etag": state.get("etag"),
        "last_modified": state.get("last_modified"),
    }
    try:
        resp = fetch_feed(feed, state.get("etag"), state.get("last_modified"), opener)
        counts = {"new": 0, "duplicate": 0, "expired": 0}
        if resp["status"] == 200:
            items = feed_parser.parse_rss(resp["body"])
            if not items:
                raise FetchError("NO_ITEMS")
            for item in items:
                counts[store.put_item_if_new(table, feed["id"], item, now)] += 1
            new_state["etag"] = resp.get("etag")
            new_state["last_modified"] = resp.get("last_modified")
        new_state.update(last_status="ok", last_error=None, consecutive_failures=0,
                         last_success_at=store.now_iso(now))
        result = {"feed": feed["id"], "outcome": "ok",
                  "http_status": resp["status"], **counts}
    except (FetchError, feed_parser.FeedParseError) as e:
        code = e.code if isinstance(e, FetchError) else "PARSE_ERROR"
        new_state.update(last_status="error", last_error=code,
                         consecutive_failures=int(state.get("consecutive_failures", 0)) + 1)
        result = {"feed": feed["id"], "outcome": "error", "error": code}

    store.put_state(table, feed["id"], new_state)
    return result


def lambda_handler(event, context):
    table = boto3.resource("dynamodb").Table(os.environ["THREAT_INTEL_TABLE"])
    now = time.time()
    results = []
    for feed in FEEDS:
        try:
            results.append(process_feed(table, feed, now))
        except Exception:
            # Storage/IAM failure: log, continue with other feeds, then raise
            # so the async invocation is retried and lands in the DLQ.
            logger.exception(json.dumps({"event": "threat_intel_fetch_failed",
                                         "feed": feed["id"]}))
            results.append({"feed": feed["id"], "outcome": "internal_error"})
    for r in results:
        logger.info(json.dumps({"event": "threat_intel_fetch", **r}))
    if any(r["outcome"] == "internal_error" for r in results):
        raise RuntimeError("threat-intel fetch had internal errors; see log")
    return {"results": results}
