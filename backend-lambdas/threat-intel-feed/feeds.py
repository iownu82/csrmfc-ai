"""
Threat-intel feed registry.

Each entry is fetched server-side by fetcher.py on the hourly schedule and
served to the browser by api.py through the CSRMFC AI API. The browser never
contacts these hosts (SC-7 / SA-9: no browser egress outside our API).

To add a source (e.g. Krebs on Security, Dark Reading, BleepingComputer,
SecurityWeek): append an entry here. allowed_hosts is enforced by the
fetcher: the URL host must be listed and redirects are refused, so a
compromised or hijacked feed cannot bounce the fetcher to another host.
Each new external host is also a new SC-7(4) external connection; record
it in the SSP boundary narrative (infra/backend/nat.tf header).
"""

FEEDS = (
    {
        "id": "thehackernews",
        "label": "The Hacker News",
        "category": "threat-intel",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "allowed_hosts": frozenset({"feeds.feedburner.com"}),
    },
)

FEEDS_BY_ID = {f["id"]: f for f in FEEDS}
