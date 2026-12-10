"""A simulated AWS account for the console and the tests: a versioned S3 and an IAM that remember what was done to them, with the same
method names and answers as boto3 for the calls S3 Sentinel makes. tests/test_response.py checks the same steps against moto.

simulate() replays an attack's CloudTrail records into the simulated S3, optionally refusing everything the attacker does after it was
blocked, builds the undo plan, carries it out and checks every file. The files are assumed to exist before the attack unless the
attacker only ever wrote them and they look new (a ransom note, or an encrypted copy of another file): CloudTrail cannot tell."""
import collections
import datetime as dt
import hashlib
import json
from sentinel_core.control_plane import NOTE
from sentinel_core.events import parse_ts
from sentinel_core.identity import classify
from . import restore as R


class ClientError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.response = {"Error": {"Code": code, "Message": msg}}


def _when(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc)


class FakeS3:
    def __init__(self, clock=None):
        self.v = collections.defaultdict(list)          # (bucket, key) -> versions, oldest first
        self.policy, self.lifecycle, self.pab = {}, {}, {}
        self.versioning = collections.defaultdict(lambda: "Enabled")
        self.n, self.clock, self.calls = 0, clock or (lambda: 0), []

    def _add(self, b, k, etag=None, size=0, marker=False, t=None):
        self.n += 1
        vid = f"v{self.n:06d}" if self.versioning[b] == "Enabled" else "null"
        if vid == "null":
            self.v[(b, k)] = [x for x in self.v[(b, k)] if x["id"] != "null"]
        self.v[(b, k)].append(dict(id=vid, t=float(self.clock() if t is None else t), marker=marker, etag=etag, size=size))
        return vid

    # ---- objects ----
    def create_bucket(self, Bucket, **_):
        self.versioning[Bucket] = "Suspended" if Bucket not in self.versioning else self.versioning[Bucket]

    def put_object(self, Bucket, Key, Body=b"", **_):
        body = Body if isinstance(Body, bytes) else str(Body).encode()
        self.calls.append(("put_object", Bucket, Key))
        return {"VersionId": self._add(Bucket, Key, '"%s"' % hashlib.md5(body).hexdigest(), len(body)), "ETag": None}

    def _find(self, b, k, vid=None):
        vs = self.v.get((b, k)) or []
        x = next((x for x in vs if x["id"] == vid), None) if vid else (vs[-1] if vs else None)
        if not x or x["marker"]:
            raise ClientError("NoSuchKey" if not vid else "NoSuchVersion", f"{b}/{k}")
        return x

    def copy_object(self, CopySource, Bucket, Key, **_):
        src = self._find(CopySource["Bucket"], CopySource["Key"], CopySource.get("VersionId"))
        self.calls.append(("copy_object", Bucket, Key))
        return {"VersionId": self._add(Bucket, Key, src["etag"], src["size"]), "CopyObjectResult": {"ETag": src["etag"]}}

    copy = copy_object

    def delete_object(self, Bucket, Key, VersionId=None, **_):
        self.calls.append(("delete_object", Bucket, Key, VersionId))
        if VersionId:
            self.v[(Bucket, Key)] = [x for x in self.v.get((Bucket, Key), []) if x["id"] != VersionId]
            return {"VersionId": VersionId}
        if self.versioning[Bucket] != "Enabled":
            self.v.pop((Bucket, Key), None)
            return {}
        return {"VersionId": self._add(Bucket, Key, marker=True), "DeleteMarker": True}

    def list_object_versions(self, Bucket, Prefix="", **_):
        vs, dm = [], []
        for (b, k), lst in sorted(self.v.items()):
            if b != Bucket or not k.startswith(Prefix):
                continue
            for i, x in enumerate(reversed(lst)):
                row = dict(Key=k, VersionId=x["id"], IsLatest=i == 0, LastModified=_when(x["t"]))
                (dm if x["marker"] else vs).append(row if x["marker"] else dict(row, ETag=x["etag"], Size=x["size"]))
        return {"Versions": vs, "DeleteMarkers": dm, "IsTruncated": False}

    def current(self, b, k):
        vs = self.v.get((b, k)) or []
        return None if not vs or vs[-1]["marker"] else vs[-1]

    # ---- bucket settings ----
    def get_bucket_versioning(self, Bucket):
        return {"Status": self.versioning[Bucket]}

    def put_bucket_versioning(self, Bucket, VersioningConfiguration):
        self.versioning[Bucket] = VersioningConfiguration["Status"]

    def get_bucket_policy(self, Bucket):
        if Bucket not in self.policy:
            raise ClientError("NoSuchBucketPolicy")
        return {"Policy": self.policy[Bucket]}

    def put_bucket_policy(self, Bucket, Policy):
        json.loads(Policy)
        self.policy[Bucket] = Policy

    def delete_bucket_policy(self, Bucket):
        self.policy.pop(Bucket, None)

    def get_bucket_lifecycle_configuration(self, Bucket):
        if not self.lifecycle.get(Bucket):
            raise ClientError("NoSuchLifecycleConfiguration")
        return {"Rules": [dict(r) for r in self.lifecycle[Bucket]]}

    def put_bucket_lifecycle_configuration(self, Bucket, LifecycleConfiguration):
        self.lifecycle[Bucket] = [dict(r) for r in LifecycleConfiguration["Rules"]]

    def delete_bucket_lifecycle(self, Bucket):
        self.lifecycle.pop(Bucket, None)

    def get_public_access_block(self, Bucket):
        if Bucket not in self.pab:
            raise ClientError("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": dict(self.pab[Bucket])}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.pab[Bucket] = dict(PublicAccessBlockConfiguration)

    def delete_public_access_block(self, Bucket):
        self.pab.pop(Bucket, None)

    # ---- what a CloudTrail record did ----
    def apply(self, r):
        rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
        n, t, b = r.get("eventName"), parse_ts(r["eventTime"]), rp.get("bucketName")
        if n in R.PUT:
            for _, k, _ in R._keys(r):
                self._add(b, k, '"%s"' % hashlib.md5(f"attacker {k} {t}".encode()).hexdigest(), 1024, t=t)
        elif n in R.DEL:
            for bb, k, vid in R._keys(r):
                if vid:                                       # the recording's version ids are not ours: the newest real version goes
                    real = [x for x in self.v.get((bb, k), []) if not x["marker"]]
                    if real:
                        self.v[(bb, k)].remove(real[-1])
                elif self.versioning[bb] == "Enabled":
                    self._add(bb, k, marker=True, t=t)
                else:
                    self.v.pop((bb, k), None)
        elif n in ("PutBucketLifecycle", "PutBucketLifecycleConfiguration"):
            cfg = rp.get("LifecycleConfiguration") or {}
            rules = cfg.get("Rule", cfg.get("Rules", []))
            self.lifecycle[b] = [dict(x) for x in (rules if isinstance(rules, list) else [rules]) if isinstance(x, dict)]
        elif n == "PutBucketVersioning":
            self.versioning[b] = str((rp.get("VersioningConfiguration") or {}).get("Status") or "Enabled")
        elif n in ("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"):
            self.pab.pop(b, None)
        elif n == "PutBucketPolicy":
            doc = rp.get("bucketPolicy")
            self.policy[b] = doc if isinstance(doc, str) else json.dumps(doc)


class FakeIAM:
    def __init__(self):
        self.user_policies, self.role_policies, self.keys = {}, {}, {}

    def put_user_policy(self, UserName, PolicyName, PolicyDocument):
        self.user_policies[(UserName, PolicyName)] = json.loads(PolicyDocument)

    def delete_user_policy(self, UserName, PolicyName):
        if self.user_policies.pop((UserName, PolicyName), None) is None:
            raise ClientError("NoSuchEntity")

    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        self.role_policies[(RoleName, PolicyName)] = json.loads(PolicyDocument)

    def delete_role_policy(self, RoleName, PolicyName):
        if self.role_policies.pop((RoleName, PolicyName), None) is None:
            raise ClientError("NoSuchEntity")

    def update_access_key(self, UserName, AccessKeyId, Status):
        self.keys[AccessKeyId] = Status

    def blocked(self, principal) -> bool:
        """Would a request by this principal be refused now? (Role sessions: the thief's session predates the block.)"""
        p = str(principal)
        if ":user/" in p:
            return any(u == p.split(":user/")[1].split("/")[-1] for u, _ in self.user_policies)
        if ":assumed-role/" in p:
            return any(r == p.split(":assumed-role/")[1].split("/")[0] for r, _ in self.role_policies)
        return False


def existed_before(records, principal) -> set:
    """Files the attacker touched that were there before it came (see the module note)."""
    seen, written = set(), set()
    for r in records:
        if classify(r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {})[1] != principal:
            continue
        n = r.get("eventName")
        for b, k, _ in R._keys(r):
            (written if n in R.PUT else seen).add((b, k))
        if n == "CopyObject" and (src := R._source(r)):
            seen.add(src)
    out = set(seen)
    for b, k in written - seen:
        base = k.rsplit("/", 1)[-1]
        if NOTE.search(base) or any((b, k[: -len(ext)]) in seen for ext in (".locked", ".enc", ".encrypted", ".crypt") if k.endswith(ext)):
            continue
        out.add((b, k))
    return out


def simulate(records, principal, block_at=None, remove_new=False) -> dict:
    """Replay the attacker's records (refused from block_at on), then plan, carry out and check the undo."""
    mine = sorted((r for r in records if classify(r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {})[1] == principal
                   and not r.get("errorCode") and r.get("eventTime")), key=lambda r: parse_ts(r["eventTime"]))
    if not mine:
        return dict(ok=False, reason="no CloudTrail records of this identity")
    t0 = parse_ts(mine[0]["eventTime"])
    done = [r for r in mine if block_at is None or parse_ts(r["eventTime"]) < block_at]
    refused = len(mine) - len(done)
    s3 = FakeS3(clock=lambda: t0 + 10 ** 6)                       # the undo happens later than the attack
    before = existed_before(mine, principal)
    for b, k in sorted(before):
        s3._add(b, k, '"%s"' % hashlib.md5(f"original {b}/{k}".encode()).hexdigest(), 2048, t=t0 - 3600)
    for r in done:
        s3.apply(r)
    plan = R.damage(done, principal)
    steps = R.resolve(plan, s3, remove_new=remove_new)
    res = R.execute(steps, s3, dry_run=False)
    back = sum(1 for b, k in before if (c := s3.current(b, k)) and c["etag"] == '"%s"' % hashlib.md5(f"original {b}/{k}".encode()).hexdigest())
    damaged = sum(1 for o in plan["objects"] if (o["bucket"], o["key"]) in before)
    return dict(ok=not res["errors"], plan=plan, steps=steps, result=res, refused=refused, requests=len(mine), files_before=len(before),
                damaged=damaged, intact_after=back, lifecycle=dict(s3.lifecycle))
