#!/usr/bin/env python3
"""
CivicPlain — .gov Jurisdiction Discovery & Verification Script

Downloads CISA's official public .gov domain registry,
filters to government jurisdictions, probes each HTTPS homepage for official civic
links (agendas, minutes, budgets, ordinances, legislation portals), and outputs a
lightweight `verified_jurisdictions.json` directory.

Strict zero-storage policy:
  - Stores ONLY directory metadata (domain, body, location, verified links, timestamp).
  - NEVER downloads or stores PDFs, extracted document text, or AI summaries.
  - Uses Python 3 standard library only (zero pip installs, $0 compute).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import io
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

CISA_DOTGOV_CSV_URL = (
    "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv"
)

USER_AGENT = (
    "CivicPlain-DirectoryBot/1.0 "
    "(+https://github.com/civicplain; official-source discovery; zero-doc-storage)"
)

CIVIC_KEYWORDS = re.compile(
    r"\b(agendas?|minutes|ordinances?|resolutions?|budget|meetings?|"
    r"legislation|legislative|public[- ]?notices?|council|commission|"
    r"fiscal[- ]?court|board[- ]?of[- ]?supervisors|dockets?|regulations?)\b",
    re.IGNORECASE,
)

PORTAL_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("legistar", re.compile(r"legistar\.com", re.IGNORECASE)),
    ("civicclerk", re.compile(r"civicclerk\.com", re.IGNORECASE)),
    ("civicplus", re.compile(r"civicplus\.com|AgendaCenter", re.IGNORECASE)),
    ("municode", re.compile(r"municode\.com", re.IGNORECASE)),
    ("boarddocs", re.compile(r"boarddocs\.com", re.IGNORECASE)),
    ("primegov", re.compile(r"primegov\.com", re.IGNORECASE)),
    ("granicus", re.compile(r"granicus\.com", re.IGNORECASE)),
]

# Maps CISA "Domain type" values to CivicPlain's normalized tier labels
TYPE_MAP = {
    "Federal - Executive": "Federal",
    "Federal - Legislative": "Federal",
    "Federal - Judicial": "Federal",
    "State": "State",
    "Territory": "State",
    "County": "County",
    "City": "Municipal",
    "Tribal": "Tribal",
}


class CivicLinkParser(HTMLParser):
    """Extracts <a> links whose URL or visible text matches civic keywords."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._current_href: Optional[str] = None
        self._current_text: List[str] = []
        self.links: List[Dict[str, str]] = []
        self.seen_urls: set[str] = set()

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self._current_href = value.strip()
                self._current_text = []
                break

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "a" or self._current_href is None:
            return
        href = self._current_href
        text = " ".join("".join(self._current_text).split())
        self._current_href = None
        self._current_text = []

        if href.startswith(("#", "mailto:", "tel:", "javascript:")):
            return
        full_url = urllib.parse.urljoin(self.base_url, href)
        parsed = urllib.parse.urlparse(full_url)
        if parsed.scheme not in ("http", "https"):
            return
        if full_url in self.seen_urls:
            return

        portal = detect_portal(full_url)
        if portal or CIVIC_KEYWORDS.search(text) or CIVIC_KEYWORDS.search(href):
            self.seen_urls.add(full_url)
            self.links.append(
                {
                    "label": (text or parsed.path.strip("/") or parsed.netloc)[:100],
                    "url": full_url,
                    "portal": portal or "official-site",
                }
            )


def detect_portal(url: str) -> Optional[str]:
    for name, pattern in PORTAL_PATTERNS:
        if pattern.search(url):
            return name
    return None


def fetch_url(url: str, timeout: int, max_bytes: int = 512_000) -> Tuple[int, str, str]:
    """Fetches text content safely with strict byte and timeout caps."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/csv;q=0.9,*/*;q=0.5",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        status = getattr(resp, "status", 200)
        raw = resp.read(max_bytes)
        charset = resp.headers.get_content_charset() or "utf-8"
        text = raw.decode(charset, errors="replace")
        return status, final_url, text


def load_cisa_rows(csv_path: Optional[str], timeout: int) -> List[Dict[str, str]]:
    """Loads CISA dotgov-data current-full.csv from a local file or official GitHub URL."""
    if csv_path:
        with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f))
    _, _, content = fetch_url(CISA_DOTGOV_CSV_URL, timeout=timeout, max_bytes=10_000_000)
    return list(csv.DictReader(io.StringIO(content)))


def normalize_row(row: Dict[str, str]) -> Optional[Dict[str, str]]:
    """Normalizes column names across CISA CSV versions and filters to valid .gov domains."""
    lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
    domain = lower.get("domain name") or lower.get("domain") or ""
    domain = domain.lower().rstrip(".")
    if not domain or not domain.endswith(".gov"):
        return None

    raw_type = lower.get("domain type") or lower.get("type") or ""
    level = TYPE_MAP.get(raw_type)
    if not level:
        return None

    return {
        "domain": domain,
        "level": level,
        "domain_type": raw_type,
        "organization": lower.get("organization name") or lower.get("agency") or domain,
        "city": lower.get("city") or "",
        "state": lower.get("state") or "",
        "security_contact": "",  # Intentionally omitted for data minimization
    }


def probe_domain(entry: Dict[str, str], timeout: int) -> Dict[str, object]:
    """Probes one official .gov domain over HTTPS and extracts civic navigation links."""
    base_url = f"https://{entry['domain']}/"
    checked_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    result: Dict[str, object] = {
        "domain": entry["domain"],
        "is_strict_gov": True,
        "level": entry["level"],
        "domain_type": entry["domain_type"],
        "organization": entry["organization"],
        "city": entry["city"],
        "state": entry["state"],
        "official_url": base_url,
        "status": "unreachable",
        "http_status": None,
        "portals_detected": [],
        "civic_links": [],
        "verified_at": checked_at,
    }

    try:
        http_status, final_url, html = fetch_url(base_url, timeout=timeout)
        result["http_status"] = http_status
        result["official_url"] = final_url
        parser = CivicLinkParser(final_url)
        parser.feed(html)

        # Keep up to 8 highest-signal links to stay compact
        links = parser.links[:8]
        portals = sorted({l["portal"] for l in links if l["portal"] != "official-site"})
        result["civic_links"] = links
        result["portals_detected"] = portals
        result["status"] = "verified" if links else "reachable_no_civic_links"
    except urllib.error.HTTPError as exc:
        result["http_status"] = exc.code
        result["status"] = f"http_{exc.code}"
    except Exception:
        result["status"] = "unreachable"

    return result


def load_manual_overrides(path: Optional[str]) -> List[Dict[str, object]]:
    """Loads optional manually verified non-.gov municipal records (e.g., bgky.org)."""
    if not path or not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return list(data.get("jurisdictions", []))
    return list(data) if isinstance(data, list) else []


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Discover and verify official U.S. .gov jurisdictions at $0."
    )
    parser.add_argument(
        "--csv",
        default=None,
        help="Optional local path to CISA current-full.csv (defaults to live GitHub CSV).",
    )
    parser.add_argument(
        "--output",
        default="data/verified_jurisdictions.json",
        help="Output JSON path (default: data/verified_jurisdictions.json).",
    )
    parser.add_argument(
        "--overrides",
        default="data/manual_overrides.json",
        help="Optional JSON file with manually verified non-.gov cities.",
    )
    parser.add_argument(
        "--levels",
        default="Municipal,County,State,Federal",
        help="Comma-separated tiers to include (Municipal,County,State,Federal,Tribal).",
    )
    parser.add_argument(
        "--state",
        default=None,
        help="Optional 2-letter state filter (e.g., KY) for faster incremental runs.",
    )
    parser.add_argument(
        "--max-domains",
        type=int,
        default=150,
        help="Maximum domains to HTTP-probe per run (0 = probe all matching rows).",
    )
    parser.add_argument("--workers", type=int, default=8, help="Concurrent HTTP workers.")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout in seconds.")
    parser.add_argument(
        "--only-verified",
        action="store_true",
        help="Write only domains with status=='verified' (plus manual overrides).",
    )
    parser.add_argument(
        "--skip-probe",
        action="store_true",
        help="Normalize CISA CSV only without sending outbound HTTP probes.",
    )
    args = parser.parse_args()

    allowed_levels = {x.strip() for x in args.levels.split(",") if x.strip()}
    state_filter = args.state.strip().upper() if args.state else None

    print(f"[CivicPlain] Loading CISA .gov registry...")
    raw_rows = load_cisa_rows(args.csv, timeout=args.timeout)

    candidates: List[Dict[str, str]] = []
    for row in raw_rows:
        norm = normalize_row(row)
        if not norm:
            continue
        if norm["level"] not in allowed_levels:
            continue
        if state_filter and norm["state"].upper() != state_filter:
            continue
        candidates.append(norm)

    # Sort deterministically: State -> Federal -> County -> Municipal, then domain
    tier_order = {"State": 0, "Federal": 1, "County": 2, "Municipal": 3, "Tribal": 4}
    candidates.sort(key=lambda r: (tier_order.get(r["level"], 9), r["state"], r["domain"]))

    total_matching = len(candidates)
    if args.max_domains > 0:
        candidates = candidates[: args.max_domains]

    print(
        f"[CivicPlain] Matched {total_matching} .gov domains; processing {len(candidates)}."
    )

    records: List[Dict[str, object]] = []
    if args.skip_probe:
        checked_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
        for c in candidates:
            records.append(
                {
                    **c,
                    "is_strict_gov": True,
                    "official_url": f"https://{c['domain']}/",
                    "status": "cataloged_unprobed",
                    "http_status": None,
                    "portals_detected": [],
                    "civic_links": [],
                    "verified_at": checked_at,
                }
            )
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = [pool.submit(probe_domain, c, args.timeout) for c in candidates]
            for fut in concurrent.futures.as_completed(futures):
                records.append(fut.result())

    if args.only_verified:
        records = [r for r in records if r.get("status") == "verified"]

    # Merge optional verified non-.gov overrides (e.g., Bowling Green bgky.org)
    overrides = load_manual_overrides(args.overrides)
    existing_domains = {str(r.get("domain", "")).lower() for r in records}
    for ov in overrides:
        dom = str(ov.get("domain", "")).lower()
        if dom and dom not in existing_domains:
            records.append(ov)
            existing_domains.add(dom)

    records.sort(key=lambda r: (str(r.get("state", "")), str(r.get("level", "")), str(r.get("domain", ""))))

    # Summary counts
    by_status: Dict[str, int] = {}
    by_level: Dict[str, int] = {}
    for r in records:
        st = str(r.get("status", "unknown"))
        lv = str(r.get("level", "unknown"))
        by_status[st] = by_status.get(st, 0) + 1
        by_level[lv] = by_level.get(lv, 0) + 1

    payload = {
        "schema_version": "1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "source": CISA_DOTGOV_CSV_URL if not args.csv else os.path.basename(args.csv),
        "storage_policy": "directory_metadata_only_no_pdfs_or_summaries",
        "total_cisa_matching": total_matching,
        "total_output_records": len(records),
        "counts_by_status": by_status,
        "counts_by_level": by_level,
        "jurisdictions": records,
    }

    out_dir = os.path.dirname(args.output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    print(f"[CivicPlain] Wrote {len(records)} records to {args.output}")
    print(f"[CivicPlain] By level: {by_level}")
    print(f"[CivicPlain] By status: {by_status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())