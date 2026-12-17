"""
BIS3 Defense - threat-intel feed API

Route:
    GET /feeds/threat-intel     newest items per feed + per-feed status

Authentication:
    Cognito authorizer on the shared API Gateway, and the JWT is verified
    again here (verify_caller), the same defense in depth as sprs/poam.
    Threat-intel items are public news, not tenant data, so no tenant
    scoping applies; any authenticated user may read them.

This function only reads DynamoDB. It never contacts the external feed
host; fetcher.py does that on a schedule.

Response shape:
    {
      "generated_at": "2026-12-17T15:40:00Z",
      "feeds": [
        {
          "id": "thehackernews", "label": "The Hacker News",
          "category": "threat-intel",
          "status": "ok" | "unavailable",
          "last_success_at": "...Z" | null,
          "items": [ { "id", "title", "link", "summary", "author",
                       "published_at", "cves": [...] }, ... ]
        }
      ]
    }
Item text is plain text (HTML stripped at ingest). published_at is UTC;
the browser renders it in the viewer's local time.

Federal compliance: AC-3, SC-7, SA-9, SI-10.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time

sys.path.insert(0, "/var/task")

import boto3

import store
from auth_helpers import verify_caller
from feeds import FEEDS
from jwt_verifier import JWTVerificationError
from responses import error, internal_error, success, unauthorized

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

ITEMS_PER_FEED = 50
# A feed whose last successful fetch is older than this is reported as
# unavailable (three missed hourly runs), even if stored items remain.
STALE_AFTER_SECONDS = 3 * 3600

_ITEM_FIELDS = ("title", "link", "summary", "author", "published_at")


def feed_status(state: dict, now: float) -> str:
    if state.get("last_status") != "ok" or not state.get("last_success_at"):
        return "unavailable"
    if now - store.iso_to_epoch(state["last_success_at"]) > STALE_AFTER_SECONDS:
        return "unavailable"
    return "ok"


def _public_item(row: dict) -> dict:
    out = {"id": row["sk"].removeprefix("ITEM#")}
    for k in _ITEM_FIELDS:
        out[k] = row.get(k) or None
    out["cves"] = list(row.get("cves") or [])
    return out


def build_payload(table, now: float) -> dict:
    feeds = []
    for feed in FEEDS:
        state = store.get_state(table, feed["id"])
        rows = store.latest_items(table, feed["id"], ITEMS_PER_FEED, now)
        feeds.append({
            "id": feed["id"],
            "label": feed["label"],
            "category": feed["category"],
            "status": feed_status(state, now),
            "last_success_at": state.get("last_success_at"),
            "items": [_public_item(r) for r in rows],
        })
    return {"generated_at": store.now_iso(now), "feeds": feeds}


def lambda_handler(event, context):
    if (event.get("httpMethod") or "").upper() != "GET":
        return error("Method not allowed", status_code=405, error_code="METHOD_NOT_ALLOWED", event=event)
    try:
        user = verify_caller(event)
    except JWTVerificationError:
        return unauthorized(event=event)

    try:
        table = boto3.resource("dynamodb").Table(os.environ["THREAT_INTEL_TABLE"])
        payload = build_payload(table, time.time())
    except Exception:
        logger.exception(json.dumps({"event": "threat_intel_read_failed"}))
        return internal_error(event=event)

    logger.info(json.dumps({"event": "threat_intel_read", "user_id": user.get("user_id"),
                            "items": sum(len(f["items"]) for f in payload["feeds"])}))
    return success(payload, event=event, allowed_methods="GET,OPTIONS")
