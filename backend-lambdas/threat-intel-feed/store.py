"""
DynamoDB access for threat-intel feed items and per-feed fetch state.

Table layout (defined in infra/backend/threat-intel.tf):
  pk            "FEED#<feed_id>"
  sk            "ITEM#<sha256(guid)[:40]>"  one row per article (dedupe key)
                "STATE"                     one row per feed (fetch status)
  published_at  ISO 8601 UTC; sort key of LSI "published_index", so a
                Query on that index returns newest first. STATE rows carry
                no published_at and therefore never appear in the index.
  expires_at    epoch seconds; DynamoDB TTL attribute (published + 30 days)

Dedupe: put_item with attribute_not_exists(sk). A guid already stored is
a no-op, so re-fetching the same feed every hour never duplicates or
rewrites an item.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

RETENTION_SECONDS = 30 * 24 * 3600
PUBLISHED_INDEX = "published_index"
STATE_SK = "STATE"


def feed_pk(feed_id: str) -> str:
    return f"FEED#{feed_id}"


def item_sk(guid: str) -> str:
    return "ITEM#" + hashlib.sha256(guid.encode("utf-8")).hexdigest()[:40]


def iso_to_epoch(iso: str) -> int:
    return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")
               .replace(tzinfo=timezone.utc).timestamp())


def now_iso(now: float | None = None) -> str:
    return datetime.fromtimestamp(now if now is not None else time.time(),
                                  tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def put_item_if_new(table, feed_id: str, item: dict, now: float) -> str:
    """Store one parsed item. Returns 'new', 'duplicate' or 'expired'."""
    published = item.get("published_at")
    estimated = published is None
    if estimated:
        published = now_iso(now)
    expires_at = iso_to_epoch(published) + RETENTION_SECONDS
    if expires_at <= now:
        return "expired"  # older than retention; would be TTL-deleted anyway

    row = {
        "pk": feed_pk(feed_id),
        "sk": item_sk(item["guid"]),
        "feed_id": feed_id,
        "guid": item["guid"],
        "title": item["title"],
        "summary": item.get("summary") or "",
        "published_at": published,
        "published_estimated": estimated,
        "ingested_at": now_iso(now),
        "expires_at": expires_at,
        "cves": list(item.get("cves") or []),
    }
    if item.get("link"):
        row["link"] = item["link"]
    if item.get("author"):
        row["author"] = item["author"]

    try:
        table.put_item(Item=row, ConditionExpression="attribute_not_exists(sk)")
        return "new"
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return "duplicate"
        raise


def get_state(table, feed_id: str) -> dict:
    resp = table.get_item(Key={"pk": feed_pk(feed_id), "sk": STATE_SK},
                          ConsistentRead=True)
    return resp.get("Item") or {}


def put_state(table, feed_id: str, state: dict) -> None:
    row = {k: v for k, v in state.items() if v is not None}
    row.update({"pk": feed_pk(feed_id), "sk": STATE_SK, "feed_id": feed_id})
    table.put_item(Item=row)


def latest_items(table, feed_id: str, limit: int, now: float) -> list[dict]:
    """Newest-first items for a feed, excluding rows past their TTL
    (DynamoDB TTL deletion can lag by up to ~48 hours)."""
    from boto3.dynamodb.conditions import Key  # boto3 is in the Lambda runtime

    resp = table.query(
        IndexName=PUBLISHED_INDEX,
        KeyConditionExpression=Key("pk").eq(feed_pk(feed_id)),
        ScanIndexForward=False,
        Limit=limit,
    )
    return [r for r in resp.get("Items", []) if int(r.get("expires_at", 0)) > now]
