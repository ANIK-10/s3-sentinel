"""Splunk BOTSv3 (botsv3.tgz, 320 MB) -> CloudTrail S3 records and S3 access-log lines.

    python scripts/convert_botsv3.py raw/_dl/botsv3.tgz raw/botsv3

The archive is a Splunk index. Its journals are scanned as plain text: nothing in it is executed and nothing is extracted to disk."""
import gzip, json, os, re, sys, tarfile, zlib

EVENT = re.compile(rb'\{"(?:eventVersion|awsRegion|eventID|userIdentity|eventTime|additionalEventData|errorCode|eventName|eventSource|eventType|'
                   rb'apiVersion|readOnly|recipientAccountId|requestID|requestParameters|responseElements|sourceIPAddress|userAgent|resources|'
                   rb'sharedEventID|vpcEndpointId|managementEvent)"')
ACCESS = re.compile(rb'[0-9a-f]{64} [a-z0-9.\-]{3,63} \[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] [^\x00-\x1f]{20,1500}')


def gunzip_members(raw):
    out, pos = bytearray(), 0
    while pos < len(raw):                                        # a journal is several gzip members in a row
        d = zlib.decompressobj(31)
        try:
            out += d.decompress(raw[pos:])
        except zlib.error:
            break
        nxt = len(raw) - len(d.unused_data)
        if nxt <= pos or not d.unused_data:
            break
        pos = nxt
    return bytes(out)


def main(src, dst):
    trail, seen, access, dec = [], set(), set(), json.JSONDecoder()
    with tarfile.open(src) as t:
        for m in t:
            if not m.isfile() or not m.name.endswith("journal.gz"):
                continue
            b = gunzip_members(t.extractfile(m).read())
            for x in EVENT.finditer(b):
                try:
                    o, _ = dec.raw_decode(b[x.start():x.start() + 200000].decode("utf8", "replace"))
                except ValueError:
                    continue
                if isinstance(o, dict) and o.get("eventTime") and o.get("eventName") and o.get("eventSource") == "s3.amazonaws.com":
                    k = o.get("eventID") or json.dumps(o, sort_keys=True)
                    if k not in seen:
                        seen.add(k)
                        trail.append(o)
            access.update(x.group().decode("utf8", "replace") for x in ACCESS.finditer(b))
    os.makedirs(dst, exist_ok=True)
    with gzip.open(os.path.join(dst, "cloudtrail_s3.json.gz"), "wt", encoding="utf8") as f:
        json.dump({"Records": trail}, f)
    with open(os.path.join(dst, "access.log"), "w", encoding="utf8") as f:
        f.write("\n".join(sorted(access)))
    print(f"{len(trail)} CloudTrail S3 events, {len(access)} access-log lines -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
