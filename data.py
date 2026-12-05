"""
data.py -- OTRF APT29 Telemetry Quick Viewer
============================================
Pretty-prints Windows Sysmon / Security / PowerShell JSON records or computes
dataset-wide statistics without requiring Neo4j.

Usage:
    python data.py                          # pretty-print first 10 records
    python data.py --stats                  # full dataset summary
    python data.py --event-id 1 --limit 10  # filter by EventID (e.g. 1=ProcessCreate)
    python data.py --search lsass --limit 5 # keyword search
"""

import os
import json
import argparse
import sys
from collections import Counter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_JSON = os.path.join(BASE_DIR, "datasets", "apt29", "apt29_evals_day1_manual_2020-05-01225525.json")

if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def run_stats(path, limit):
    channels = Counter()
    hosts = Counter()
    sysmon_ids = Counter()
    timestamps = []
    total = 0

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total += 1
            if limit and total > limit:
                total -= 1
                break
            rec = json.loads(line)
            ch = rec.get("Channel", "UNKNOWN")
            channels[ch] += 1
            hosts[rec.get("Hostname", "UNKNOWN")] += 1
            ts = rec.get("EventTime") or rec.get("@timestamp")
            if ts:
                timestamps.append(str(ts))
            if "Sysmon" in ch:
                sysmon_ids[rec.get("EventID")] += 1

    print("=" * 60)
    print("  OTRF APT29 (Day 1) DATASET SUMMARY")
    print("=" * 60)
    print(f"  Total records : {total:,}")
    if timestamps:
        print(f"  Time range    : {min(timestamps)} -> {max(timestamps)}")
    print("\n  Hosts:")
    for h, cnt in hosts.most_common():
        print(f"    {h:<30} {cnt:>8,}")
    print("\n  Channels:")
    for ch, cnt in channels.most_common():
        print(f"    {ch:<55} {cnt:>8,}")
    print("\n  Sysmon EventIDs:")
    for eid, cnt in sysmon_ids.most_common():
        print(f"    EventID {str(eid):<10} {cnt:>8,}")
    print()


def main():
    parser = argparse.ArgumentParser(description="OTRF APT29 JSON Viewer")
    parser.add_argument("--file", default=DEFAULT_JSON)
    parser.add_argument("--limit", type=int, default=10, help="Max records (0 = all)")
    parser.add_argument("--channel", default=None, help="Filter by channel substring")
    parser.add_argument("--event-id", type=int, default=None, help="Filter by EventID")
    parser.add_argument("--search", default=None, help="Keyword filter")
    parser.add_argument("--json", action="store_true", help="Output raw JSON lines")
    parser.add_argument("--stats", action="store_true", help="Print dataset statistics")
    args = parser.parse_args()

    limit = args.limit if args.limit != 0 else None
    if args.stats:
        run_stats(args.file, limit)
        return

    shown = 0
    with open(args.file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if args.channel and args.channel.lower() not in rec.get("Channel", "").lower():
                continue
            if args.event_id is not None and rec.get("EventID") != args.event_id:
                continue
            if args.search and args.search.lower() not in line.lower():
                continue

            if args.json:
                print(json.dumps(rec, indent=2, ensure_ascii=False))
            else:
                print("-" * 60)
                print(f"Host: {rec.get('Hostname')} | Channel: {rec.get('Channel')} | EventID: {rec.get('EventID')} | Time: {rec.get('EventTime')}")
                for k in ("Image", "CommandLine", "ParentImage", "ParentCommandLine",
                          "TargetImage", "SourceImage", "TargetFilename",
                          "DestinationIp", "DestinationPort", "QueryName",
                          "TargetObject", "ScriptBlockText", "User"):
                    if rec.get(k):
                        print(f"  {k}: {str(rec[k])[:160]}")
            shown += 1
            if limit and shown >= limit:
                break
    print(f"\n[OK] Displayed {shown} record(s).")


if __name__ == "__main__":
    main()
