#!/usr/bin/env python3
"""Inspect raw email headers and summarize the Received path."""
import argparse, json, re
from email.parser import Parser
from email.utils import parsedate_to_datetime

def _host(pattern, value):
    match = re.search(pattern, value, re.I)
    return match.group(1).strip("[]().,") if match else None

def _date(value):
    try:
        dt = parsedate_to_datetime(value)
        return dt.isoformat() if dt else None
    except (TypeError, ValueError, OverflowError):
        return None

def analyze(raw):
    msg = Parser().parsestr(raw, headersonly=True)
    hops = []
    for index, value in enumerate(msg.get_all("Received", []), 1):
        date_part = value.rsplit(";", 1)[-1].strip() if ";" in value else ""
        hops.append({
            "hop": index,
            "from": _host(r"\bfrom\s+([^\s;]+)", value),
            "by": _host(r"\bby\s+([^\s;]+)", value),
            "date": _date(date_part),
        })
    auth = []
    for value in msg.get_all("Authentication-Results", []):
        auth.append({
            "spf": re.findall(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", value, re.I),
            "dkim": re.findall(r"\bdkim=(pass|fail|policy|neutral|none|temperror|permerror)\b", value, re.I),
            "dmarc": re.findall(r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b", value, re.I),
        })
    dates = [h["date"] for h in hops if h["date"]]
    anomalies = []
    for older, newer in zip(dates, dates[1:]):
        if older < newer:
            anomalies.append("Received timestamps are not newest-first; inspect the route manually.")
            break
    date_header = _date(msg.get("Date", ""))
    return {
        "subject": msg.get("Subject"),
        "from": msg.get("From"),
        "to": msg.get("To"),
        "message_id": msg.get("Message-ID"),
        "date": date_header,
        "received_hops": hops,
        "authentication_results": auth,
        "anomalies": anomalies,
    }

def main(argv=None):
    p=argparse.ArgumentParser(description="Summarize an RFC 5322 message header without contacting mail servers.")
    p.add_argument("file", help="raw .eml or header-only text file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 1 if no Received hops or a timestamp anomaly is found")
    a=p.parse_args(argv)
    try:
        with open(a.file, encoding="utf-8", errors="replace") as f: report=analyze(f.read())
    except OSError as exc: p.error(str(exc))
    if a.json: print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print("Subject:", report["subject"] or "(none)")
        print("Date:", report["date"] or "(unparsed)")
        print("Received hops:", len(report["received_hops"]))
        for h in report["received_hops"]: print(f"  {h['hop']}. {h['from'] or '?'} -> {h['by'] or '?'} ({h['date'] or 'date unavailable'})")
        for item in report["authentication_results"]: print("Authentication:", item)
        for note in report["anomalies"]: print("Warning:", note)
    return 1 if a.strict and (not report["received_hops"] or report["anomalies"]) else 0

if __name__=="__main__": raise SystemExit(main())
