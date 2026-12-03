"""Risky configuration changes and calls, recognised by what they DO (contract 1.3).

A bucket policy that opens data to the world is one API call: no volume-based model can see it. Each S3 event is therefore
checked for its meaning, and the result is stored as flags next to the counters.  Only successful calls raise a flag (a denied
attempt is already counted in denied_count).  Used by the Behaviour Detector Lambda and by training: same code."""
import re

# flag -> (severity, text). 'critical' alerts on its own unless this principal does it in normal operation.
FLAGS = {
    "public_acl": ("critical", "object or bucket made public by ACL"),
    "public_policy": ("critical", "policy grants access to everyone"),
    "external_policy": ("critical", "policy grants access to another AWS account"),
    "external_replication": ("critical", "data replicated to another account"),
    "block_public_off": ("critical", "public access block removed or weakened"),
    "versioning_off": ("critical", "versioning suspended"),
    "mfa_delete_off": ("critical", "MFA delete disabled"),
    "fast_expiry": ("critical", "lifecycle rule deletes data within days"),
    "logging_off": ("critical", "access logging disabled"),
    "encryption_off": ("critical", "default encryption removed"),
    "foreign_kms": ("critical", "data encrypted with another account's KMS key"),
    "ssec_copy": ("critical", "objects re-encrypted with a customer-supplied key"),
    "lock_weakened": ("critical", "object lock or legal hold weakened or bypassed"),
    "ransom_note": ("critical", "object named like a ransom note uploaded"),
    "foreign_copy": ("critical", "objects copied to another account's bucket"),
    "policy_removed": ("notable", "bucket policy deleted"),
    "replication_changed": ("notable", "replication added, changed or removed"),
    "lifecycle_removed": ("notable", "lifecycle rules deleted"),
    "bucket_deleted": ("notable", "bucket deleted"),
    "cors_open": ("notable", "CORS opened to every origin"),
    "website_on": ("notable", "static website hosting enabled"),
    "batch_job": ("notable", "S3 Batch Operations job created"),
}
CRITICAL = frozenset(k for k, (s, _) in FLAGS.items() if s == "critical")
PUBLIC_ACL = {"public-read", "public-read-write", "authenticated-read"}
GROUPS = ("/groups/global/AllUsers", "/groups/global/AuthenticatedUsers", "/groups/global/AuthenticatedUsers")
# conditions that really limit who can use a statement
LIMITS = ("aws:sourcevpce", "aws:sourcevpc", "aws:sourceip", "aws:vpcsourceip", "aws:principalorgid", "aws:principalorgpaths",
          "aws:principalaccount", "aws:sourceaccount", "aws:sourcearn", "aws:sourceorgid", "aws:principalarn", "aws:userid",
          "aws:principaltag", "s3:dataaccesspointaccount", "s3:accesspointnetworkorigin", "aws:viaawsservice")
EXPIRY_DAYS = 7
NOTE = re.compile(r"ransom|(how|readme|read_me|restore|recover|decrypt)[^/]{0,24}(decrypt|recover|restore|unlock|files|your|encrypted)"
                  r"|(files?|data)[^/]{0,12}(encrypted|deleted|stolen|locked)|(un)?lock[^/]{0,12}(files|instructions)|!{2,}read|warning\.txt$", re.I)
NOTE_EXT = (".txt", ".html", ".htm", ".md", ".rtf", ".hta", ".url", "")
ACCOUNT = re.compile(r"^\d{12}$")


def _one(v):
    """CloudTrail writes query parameters as "x" or ["x"]."""
    return v[0] if isinstance(v, (list, tuple)) and v else v


def _list(v):
    return list(v) if isinstance(v, (list, tuple)) else [] if v in (None, "") else [v]


def _dict(v):
    return v if isinstance(v, dict) else {}


def _true(v):
    return str(_one(v)).strip().lower() == "true"


def _get(d, *names):
    low = {str(k).lower(): v for k, v in _dict(d).items()}
    return next((low[n.lower()] for n in names if n.lower() in low), None)


def _account(arn):
    s = str(arn or "")
    p = s.split(":")
    return s if ACCOUNT.match(s) else p[4] if len(p) > 5 and ACCOUNT.match(p[4]) else None


def _policy(doc, own):
    """Flags for a resource policy document. own: account ids that belong to this bucket's owner."""
    if isinstance(doc, str):
        import json
        try:
            doc = json.loads(doc)
        except ValueError:
            return set()
    out = set()
    for s in _list(_get(doc, "Statement")):
        if not isinstance(s, dict) or str(s.get("Effect")).lower() != "allow":
            continue
        pr = s.get("Principal")
        who = [pr] if isinstance(pr, str) else [x for k, v in _dict(pr).items() if k in ("AWS", "CanonicalUser", "Federated") for x in _list(v)
                                                if k == "AWS"]
        cond = {str(k).lower().split("/")[0] for op in _dict(s.get("Condition")).values() for k in _dict(op)}
        limited = any(c in LIMITS for c in cond)
        if "NotPrincipal" in s and not limited:
            out.add("public_policy")
        for w in who:
            if w == "*":
                if not limited:
                    out.add("public_policy")
            elif (a := _account(w)) and own and a not in own:
                out.add("external_policy")
    return out


def _grants_public(rp):
    if str(_one(_get(rp, "x-amz-acl")) or "").lower() in PUBLIC_ACL:
        return True
    heads = " ".join(str(_one(v)) for k, v in rp.items() if str(k).lower().startswith("x-amz-grant-"))
    acl = _get(rp, "AccessControlPolicy")
    grants = _list(_get(_get(acl, "AccessControlList"), "Grant"))
    uris = " ".join(str(_dict(_get(g, "Grantee")).get("URI", "")) for g in grants if isinstance(g, dict))
    return any(g in heads + " " + uris for g in GROUPS)


def _expires_fast(rule):
    if not isinstance(rule, dict) or str(_get(rule, "Status") or "Enabled").lower() != "enabled":
        return False
    for name, field in (("Expiration", "Days"), ("NoncurrentVersionExpiration", "NoncurrentDays")):
        for e in _list(_get(rule, name)):
            try:
                if 0 <= float(_one(_get(e, field))) <= EXPIRY_DAYS:
                    return True
            except (TypeError, ValueError):
                pass
            d = _get(e, "Date")
            if d:
                return True                                  # a fixed date deletes everything older, at once
    return False


def risky(r: dict) -> set:
    """CloudTrail S3 record -> set of FLAGS keys."""
    if r.get("errorCode") or r.get("eventSource") not in ("s3.amazonaws.com", "s3-control.amazonaws.com", "s3express.amazonaws.com"):
        return set()
    ui = _dict(r.get("userIdentity"))
    if ui.get("type") == "AWSService" or ui.get("invokedBy") in ("AWS Internal", "s3.amazonaws.com"):
        return set()
    n, rp, out = str(r.get("eventName", "")), _dict(r.get("requestParameters")), set()
    own = {str(x) for x in (r.get("recipientAccountId"),) if x} or {str(x) for x in (ui.get("accountId"),) if x}
    res = [x for x in _list(r.get("resources")) if isinstance(x, dict)]
    if n in ("PutBucketAcl", "PutObjectAcl", "PutObject", "CopyObject", "CreateBucket", "CreateMultipartUpload", "PostObject") and _grants_public(rp):
        out.add("public_acl")
    if n in ("PutBucketPolicy", "PutAccessPointPolicy", "PutMultiRegionAccessPointPolicy"):
        out |= _policy(_get(rp, "bucketPolicy", "policyDocument", "policy", "Policy", "details"), own)
    if "PublicAccessBlock" in n and n.startswith(("Put", "Delete")):
        c = _dict(_get(rp, "PublicAccessBlockConfiguration"))
        if n.startswith("Delete") or any(str(_one(c.get(k))).lower() == "false" for k in (
                "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            out.add("block_public_off")
    if n == "PutBucketVersioning":
        c = _dict(_get(rp, "VersioningConfiguration"))
        if str(_one(c.get("Status"))).lower() in ("suspended", "disabled"):
            out.add("versioning_off")
        if str(_one(_get(c, "MfaDelete", "MFADelete"))).lower() == "disabled":
            out.add("mfa_delete_off")
    if n in ("PutBucketLifecycle", "PutBucketLifecycleConfiguration"):
        rules = _list(_get(_get(rp, "LifecycleConfiguration"), "Rule", "Rules"))
        if any(_expires_fast(x) for x in rules):
            out.add("fast_expiry")
    if n == "PutBucketLogging" and not _get(_get(rp, "BucketLoggingStatus"), "LoggingEnabled"):
        out.add("logging_off")
    if n == "DeleteBucketEncryption":
        out.add("encryption_off")
    if n == "PutBucketReplication":
        out.add("replication_changed")
        for x in _list(_get(_get(rp, "ReplicationConfiguration"), "Rule", "Rules")):
            d = _dict(_get(x, "Destination"))
            a = str(_one(d.get("Account")) or "")
            k = _account(_get(_get(d, "EncryptionConfiguration"), "ReplicaKmsKeyID"))
            if (a and own and a not in own) or (k and own and k not in own):
                out.add("external_replication")
    if n == "DeleteBucketReplication":
        out.add("replication_changed")
    key_id = _one(_get(rp, "x-amz-server-side-encryption-aws-kms-key-id"))
    if n == "PutBucketEncryption":
        c = _get(rp, "ServerSideEncryptionConfiguration")
        for x in _list(_get(c, "Rule", "Rules")):
            key_id = key_id or _one(_get(_get(x, "ApplyServerSideEncryptionByDefault"), "KMSMasterKeyID"))
    if n in ("PutObject", "CopyObject", "CreateMultipartUpload", "PutBucketEncryption") and (a := _account(key_id)) and own and a not in own:
        out.add("foreign_kms")
    if n == "CopyObject" and ("x-amz-server-side-encryption-customer-algorithm" in {str(k).lower() for k in rp} or
                              _dict(r.get("additionalEventData")).get("SSEApplied") == "SSE_C"):
        out.add("ssec_copy")
    if n in ("CopyObject", "PutObject", "ReplicateObject") and own:
        caller = str(ui.get("accountId") or "")
        owners = {str(x.get("accountId")) for x in res if x.get("type") == "AWS::S3::Bucket" and ACCOUNT.match(str(x.get("accountId") or ""))}
        if n == "CopyObject" and caller and any(o != caller for o in owners):
            out.add("foreign_copy")
    if (n in ("PutObjectLockConfiguration", "DeleteObjectLockConfiguration") and
            not _get(_get(_get(rp, "ObjectLockConfiguration"), "Rule"), "DefaultRetention")):
        out.add("lock_weakened")
    if n == "PutObjectLegalHold" and str(_one(_get(_get(rp, "LegalHold", "ObjectLockLegalHold"), "Status"))).upper() == "OFF":
        out.add("lock_weakened")
    if n in ("DeleteObject", "DeleteObjects", "PutObjectRetention") and _true(_get(rp, "x-amz-bypass-governance-retention")):
        out.add("lock_weakened")
    if n in ("PutObject", "CompleteMultipartUpload", "PostObject", "CopyObject"):
        base = str(_one(_get(rp, "key")) or "").rsplit("/", 1)[-1]
        ext = "." + base.rsplit(".", 1)[1].lower() if "." in base else ""
        if base and ext in NOTE_EXT and NOTE.search(base):
            out.add("ransom_note")
    if n == "DeleteBucketPolicy":
        out.add("policy_removed")
    if n in ("DeleteBucketLifecycle", "DeleteBucketLifecycleConfiguration"):
        out.add("lifecycle_removed")
    if n == "DeleteBucket":
        out.add("bucket_deleted")
    if n == "PutBucketCors":
        rules = _list(_get(_get(rp, "CORSConfiguration"), "CORSRule", "CORSRules"))
        if any("*" in _list(_get(x, "AllowedOrigin", "AllowedOrigins")) for x in rules):
            out.add("cors_open")
    if n == "PutBucketWebsite":
        out.add("website_on")
    if n == "CreateJob":
        out.add("batch_job")
    return out
