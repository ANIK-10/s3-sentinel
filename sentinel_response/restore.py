"""The undo plan: from CloudTrail, which files an attacker damaged and how to put each one back.

damage(records, principal) reads CloudTrail records only, so it works offline on downloaded trail files. Per file it keeps what was done
and the moment of the first damaging call (the cut): the version to go back to is the last one written before that moment.

resolve(plan, s3) then looks at each file's versions (ListObjectVersions) and decides the exact calls:
  deleted         remove the delete markers placed since the cut, so the old version is current again
  overwritten     copy the last version from before the cut back on top; the attacker's versions stay, as evidence
  created         new files of the attacker (encrypted copies, ransom notes): listed for review, deleted only with remove_new=True
  version purged  gone from S3 if no older version survives: restore it from a backup
  conflict        someone else wrote the file after the attacker: a person decides
  not versioned   the bucket kept no old versions: restore from a backup
execute(steps, s3) makes the calls (in versioned buckets every one of them can itself be undone) and checks the result."""
import collections
import time
from urllib.parse import unquote
from sentinel_core.control_plane import FLAGS, risky
from sentinel_core.events import parse_ts
from sentinel_core.identity import classify
from .execute import code

PUT = {"PutObject", "CopyObject", "CompleteMultipartUpload", "PostObject"}
DEL = {"DeleteObject", "DeleteObjects"}
COPY_LIMIT = 5 * 1024 ** 3              # CopyObject copies at most 5 GB in one call; bigger files need a multipart copy
DAY = 86400


def _d(v):
    return v if isinstance(v, dict) else {}


def _from_resources(r):
    """The objects a record names in resources[]: real CloudTrail puts them there when requestParameters does not."""
    arns = (str(_d(x).get("ARN") or "") for x in r.get("resources") or () if _d(x).get("type") == "AWS::S3::Object")
    return [(*a.split(":::", 1)[1].split("/", 1), None) for a in arns if ":::" in a and "/" in a.split(":::", 1)[1]]


def _keys(r):
    """CloudTrail record -> [(bucket, key, versionId)] it acts on."""
    rp = _d(r.get("requestParameters"))
    b = rp.get("bucketName")
    if r.get("eventName") == "DeleteObjects":
        objs = _d(rp.get("delete")).get("objects") or _d(rp.get("delete")).get("Object") or []
        out = [(b, o.get("key") or o.get("Key"), o.get("versionId") or o.get("VersionId")) for o in objs if isinstance(o, dict)]
        return [x for x in out or _from_resources(r) if x[0] and x[1]]
    if b and rp.get("key"):
        return [(b, rp.get("key"), rp.get("versionId"))]
    # A delete made in the S3 console: the DeleteObjects record names only the bucket (ARNPrefix), and each file gets its own
    # DeleteObject record (AwsServiceEvent) with requestParameters null and the file in resources[].
    return [x for x in _from_resources(r) if x[0] and x[1]]


def _source(r):
    s = unquote(str(_d(r.get("requestParameters")).get("x-amz-copy-source") or "")).lstrip("/").split("?")[0]
    return tuple(s.split("/", 1)) if "/" in s else None


def _ssec(r):
    rp, ae = _d(r.get("requestParameters")), _d(r.get("additionalEventData"))
    return ae.get("SSEApplied") == "SSE_C" or "x-amz-server-side-encryption-customer-algorithm" in {str(k).lower() for k in rp}


def folder(key):
    parts = str(key).split("/")
    return "/".join(parts[:2]) + "/" if len(parts) > 2 else parts[0] + "/" if len(parts) == 2 else "(top level)"


def _midnight_after(t):
    return (int(t) // DAY + 1) * DAY


def deadline(r):
    """A fast lifecycle rule: when S3 may start deleting for good (it adds the days to the change and rounds up to midnight UTC)."""
    cfg = _d(_d(r.get("requestParameters")).get("LifecycleConfiguration"))
    rules = cfg.get("Rule", cfg.get("Rules", []))
    best = None
    for x in rules if isinstance(rules, list) else [rules]:
        if not isinstance(x, dict) or str(x.get("Status", "Enabled")).lower() != "enabled":
            continue
        for name, field in (("NoncurrentVersionExpiration", "NoncurrentDays"), ("Expiration", "Days")):
            e = _d(x.get(name))
            try:
                at = _midnight_after(parse_ts(r["eventTime"]) + float(e[field]) * DAY)
            except (KeyError, TypeError, ValueError):
                continue
            if best is None or at < best[0]:
                best = (at, name, x.get("ID"))
    return best


def damage(records, principal, since=None, until=None) -> dict:
    """CloudTrail records (any principals; others are used to spot conflicts) -> the undo plan for one principal."""
    ok = [r for r in records or () if isinstance(r, dict) and not r.get("errorCode") and r.get("eventTime")
          and r.get("eventSource") in ("s3.amazonaws.com", None)]
    ok.sort(key=lambda r: parse_ts(r["eventTime"]))
    who = lambda r: classify(_d(r.get("userIdentity")))[1]
    objs, exposed, config, others = {}, collections.defaultdict(lambda: [0, 0]), [], collections.defaultdict(list)
    first = last = None
    for r in ok:
        t, name = parse_ts(r["eventTime"]), r.get("eventName")
        if since is not None and t < since or until is not None and t > until:
            continue
        if who(r) != principal:
            if name in PUT | DEL:
                for b, k, _ in _keys(r):
                    others[(b, k)].append(t)
            continue
        first, last = first or t, t
        if (fl := risky(r)) and name not in PUT | DEL | {"GetObject"}:
            dl = deadline(r) if "fast_expiry" in fl else None
            config.append(dict(t=t, bucket=_d(r.get("requestParameters")).get("bucketName"), event=name, flags=sorted(fl),
                               what=[FLAGS[f][1] for f in sorted(fl) if f in FLAGS], deadline=dl[0] if dl else None))
        rp = _d(r.get("requestParameters"))
        if name == "GetObject":
            for b, k, _ in _keys(r):
                e = exposed[(b, folder(k))]
                e[0] += 1
                e[1] += int(float(_d(r.get("additionalEventData")).get("bytesTransferredOut") or 0))
            continue
        if name == "CopyObject" and (src := _source(r)) and src != (rp.get("bucketName"), rp.get("key")):
            exposed[(src[0], folder(src[1]))][0] += 1                # copied somewhere else: a read too
        if name not in PUT | DEL:
            continue
        for b, k, vid in _keys(r):
            o = objs.setdefault((b, k), dict(bucket=b, key=k, did=[], cut=t, last=t, destroyed=[]))
            o["last"] = t
            did = ("re-encrypted with an outside key" if _ssec(r) else "overwritten or created") if name in PUT else \
                  "old version destroyed" if vid else "deleted"
            if did not in o["did"]:
                o["did"].append(did)
            if vid:
                o["destroyed"].append(vid)
    for o in objs.values():
        o["conflict"] = any(t >= o["cut"] for t in others.get((o["bucket"], o["key"]), ()))
        o["plan"] = "conflict" if o["conflict"] else "lost" if "old version destroyed" in o["did"] else "roll back"
    rows = sorted(objs.values(), key=lambda o: (o["cut"], o["bucket"], o["key"]))
    deadlines = [c["deadline"] for c in config if c.get("deadline")]
    n = collections.Counter(d for o in rows for d in o["did"])
    return dict(version=1, principal=principal, since=since, until=until, first=first, last=last, made_at=int(time.time()),
                summary=dict(files=len(rows), deleted=n["deleted"], overwritten=n["overwritten or created"],
                             reencrypted=n["re-encrypted with an outside key"], destroyed=n["old version destroyed"],
                             conflicts=sum(o["conflict"] for o in rows), exposed_files=sum(v[0] for v in exposed.values()),
                             exposed_bytes=sum(v[1] for v in exposed.values()), config_changes=len(config)),
                deadline=min(deadlines) if deadlines else None, config=config, objects=rows,
                exposed=sorted((dict(bucket=b, folder=f, files=v[0], bytes=v[1]) for (b, f), v in exposed.items()), key=lambda e: -e["files"]),
                buckets=sorted({o["bucket"] for o in rows}))


# ---- from the plan to exact calls ----------------------------------------------------------------------------------------------------
def _epoch(v):
    return v.timestamp() if hasattr(v, "timestamp") else float(v)


def versions(s3, bucket, key) -> list:
    out, kw = [], dict(Bucket=bucket, Prefix=key)
    while True:
        r = s3.list_object_versions(**kw)
        for v in r.get("Versions") or ():
            if v["Key"] == key:
                out.append(dict(id=v["VersionId"], t=_epoch(v["LastModified"]), latest=bool(v.get("IsLatest")), marker=False,
                                etag=v.get("ETag"), size=int(v.get("Size") or 0)))
        for v in r.get("DeleteMarkers") or ():
            if v["Key"] == key:
                out.append(dict(id=v["VersionId"], t=_epoch(v["LastModified"]), latest=bool(v.get("IsLatest")), marker=True, etag=None, size=0))
        if not r.get("IsTruncated"):
            break
        kw.update(KeyMarker=r.get("NextKeyMarker"), VersionIdMarker=r.get("NextVersionIdMarker"))
        if not kw["KeyMarker"] or kw["KeyMarker"] > key:
            break
    return sorted(out, key=lambda v: v["t"])


def resolve(plan, s3, remove_new=False) -> list:
    """-> one step per damaged file: bucket, key, status, calls, good (the version restored), note."""
    out = []
    for o in plan["objects"]:
        b, k = o["bucket"], o["key"]
        step = dict(bucket=b, key=k, did=o["did"], calls=[], good=None, note="")
        if o["plan"] == "conflict":
            out.append(dict(step, status="conflict", note="someone else wrote this file after the attacker: check it by hand"))
            continue
        vs = versions(s3, b, k)
        before = [v for v in vs if v["t"] < o["cut"]]
        after = [v for v in vs if v["t"] >= o["cut"]]
        good = before[-1] if before else None
        latest = next((v for v in vs if v["latest"]), None)
        if vs and all(v["id"] in (None, "null") for v in vs) or (not vs and "deleted" in o["did"] and "old version destroyed" not in o["did"]):
            out.append(dict(step, status="not versioned", note="this bucket kept no old versions: if the file existed before, restore it from a backup"))
        elif good is None and ("old version destroyed" in o["did"] or not vs):
            out.append(dict(step, status="lost", note="every earlier version was destroyed: restore from a backup"))
        elif good is None or good["marker"]:
            calls = [dict(op="delete_object", params=dict(Bucket=b, Key=k))] if remove_new and latest and not latest["marker"] else []
            out.append(dict(step, status="remove" if calls else "created", calls=calls,
                            note="a new file from the attacker: keep a copy for the investigation, then delete it"))
        elif latest and (latest["id"] == good["id"] or (not latest["marker"] and latest["t"] >= o["cut"] and _plain_same(latest, good))):
            out.append(dict(step, status="fine", good=good["id"]))           # untouched, or already put back (same content)
        elif after and all(v["marker"] for v in after):
            out.append(dict(step, status="undelete", good=good["id"],
                            calls=[dict(op="delete_object", params=dict(Bucket=b, Key=k, VersionId=v["id"])) for v in reversed(after)]))
        else:
            src = dict(Bucket=b, Key=k, VersionId=good["id"])
            big = good["size"] > COPY_LIMIT
            out.append(dict(step, status="copy back", good=good["id"],
                            calls=[dict(op="copy" if big else "copy_object", params=dict(CopySource=src, Bucket=b, Key=k))],
                            note="larger than 5 GB: copied in parts" if big else ""))
        if "old version destroyed" in o["did"] and out[-1]["status"] in ("undelete", "copy back", "fine"):
            out[-1]["note"] = "some versions were destroyed, but an older one survived"
    return out


def execute(steps, s3, dry_run=True) -> dict:
    """Make the calls of every step, then check each file. -> counts and the steps with errors."""
    errors = []
    for s in steps:
        for c in s["calls"]:
            if dry_run:
                continue
            try:
                getattr(s3, c["op"])(**c["params"])
            except Exception as e:
                errors.append(dict(bucket=s["bucket"], key=s["key"], op=c["op"], error=f"{code(e)}: {e}"))
                s["status"] = "failed"
                break
    checked = 0
    if not dry_run:
        for s in steps:
            if s["status"] not in ("undelete", "copy back") or not s["good"]:
                continue
            vs = versions(s3, s["bucket"], s["key"])
            cur = next((v for v in vs if v["latest"]), None)
            good = next((v for v in vs if v["id"] == s["good"]), None)
            same = cur and good and not cur["marker"] and (cur["id"] == good["id"] or (cur["size"] == good["size"] and _same_tag(cur, good)))
            s["checked"] = bool(same)
            checked += bool(same)
            if not same:
                errors.append(dict(bucket=s["bucket"], key=s["key"], op="check", error="the current version is not the restored one"))
    return dict(counts=dict(collections.Counter(s["status"] for s in steps)), checked=checked, errors=errors, dry_run=dry_run)


def _plain(e):
    return isinstance(e, str) and len(e.strip('"')) == 32 and "-" not in e


def _plain_same(a, b):
    """Same content for certain: single-part files without KMS have their MD5 as ETag."""
    return _plain(a["etag"]) and a["etag"] == b["etag"] and a["size"] == b["size"]


def _same_tag(a, b):
    """ETags are content hashes only for single-part files without KMS: compare them only then."""
    return a["etag"] == b["etag"] if _plain(a["etag"]) and _plain(b["etag"]) else True


def steps_text(plan, steps=None) -> list:
    """The plan in order, in plain words."""
    s = plan["summary"]
    out = ["Block the attacker first (the containment actions), so nothing you put back is damaged again."]
    if plan.get("deadline"):
        out.append(f"Before {time.strftime('%d %b %Y %H:%M UTC', time.gmtime(plan['deadline']))}: switch off the lifecycle rule the attacker "
                   "set, or S3 deletes the old versions this undo needs, for good.")
    if plan["buckets"]:
        out.append("Check that versioning is on for " + ", ".join(plan["buckets"][:6]) + ("…" if len(plan["buckets"]) > 6 else "") + ".")
    if s["files"]:
        out.append(f"Put back the {s['files']:,} files the attacker wrote or deleted: python scripts/respond.py restore --plan PLAN.json "
                   "(a dry run), then add --execute.")
    if steps:
        c = collections.Counter(x["status"] for x in steps)
        if c["created"]:
            out.append(f"Review {c['created']:,} new files the attacker made (encrypted copies, ransom notes); keep one copy, delete the rest.")
        if c["lost"] + c["not versioned"]:
            out.append(f"Restore {c['lost'] + c['not versioned']:,} files from a backup: S3 has no earlier version of them.")
        if c["conflict"]:
            out.append(f"Decide by hand for {c['conflict']:,} files that someone else changed after the attacker.")
    if s["exposed_files"]:
        out.append(f"Data possibly stolen: {s['exposed_files']:,} files read. Check whether personal data is among them; the law may require "
                   "you to report it.")
    return out
