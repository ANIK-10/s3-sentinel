"""OTRF AWS_S3_HoneyBucketLogs.csv -> CloudTrail-shaped S3 data events.

301 REAL anonymous hits on an exposed honeypot bucket (internet scanners), which is the one public source
of genuine `anonymous` positives for this project. The CSV stores userIdentity / requestParameters as
Python-repr strings, so they are parsed with ast.literal_eval (never eval).

    python scripts/convert_honeybucket.py AWS_S3_HoneyBucketLogs.csv raw/honeybucket/events.json
"""
import ast, csv, json, os, sys

csv.field_size_limit(10 ** 7)


def row_to_record(row: dict):
    def lit(s, default):
        try:
            v = ast.literal_eval((s or "").strip())
            return v if isinstance(v, dict) else default
        except (ValueError, SyntaxError):
            return default

    name = (row.get("Event Name") or "").strip()
    ts = (row.get("Event DateTime") or "").strip()
    if not name or not ts:
        return None
    return {"eventVersion": "1.08", "eventTime": ts, "eventSource": "s3.amazonaws.com", "eventName": name,
            "userIdentity": lit(row.get("User ID"), {"type": "AWSAccount", "principalId": "", "accountId": "ANONYMOUS_PRINCIPAL"}),
            "requestParameters": lit(row.get("Request Parameters"), {}),
            "sourceIPAddress": (row.get("Source IP") or "").strip(),
            "userAgent": (row.get("Request User Agent") or "").strip(),
            "eventID": (row.get("Event ID") or "").strip(), "requestID": (row.get("Request ID") or "").strip(),
            "eventType": (row.get("Event Type") or "AwsApiCall").strip(),
            "readOnly": name.startswith(("Get", "List", "Head")),
            # the honeypot recorded object/bucket access, i.e. S3 DATA events
            "managementEvent": False, "eventCategory": "Data",
            "label": True, "attack_name": "honeybucket_anonymous_scan"}


def main(src, dst):
    with open(src, newline="", encoding="utf-8-sig", errors="replace") as f:
        recs = [r for r in (row_to_record(row) for row in csv.DictReader(f)) if r]
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump({"Records": recs}, f)
    print(f"wrote {len(recs)} records -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
