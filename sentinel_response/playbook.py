"""Containment: the moment an alert fires, what to do about it. Each action is a list of exact AWS calls plus the calls that undo it.

Nothing here calls AWS. sentinel_response.execute carries actions out (in AWS through boto3, in the console against a simulated account).

Three modes, chosen by the account owner:
  suggest  (default) show the actions and the matching AWS CLI commands; a person runs them
  approve  every action waits until a person approves it (in AWS: a single-use link sent with the alert)
  auto     act at once, but only within the guardrails in guard(): a high-risk alert or a risky change this user never makes, never a
           protected identity, never an action marked auto_ok=False (blocking a role, touching another account)

Who can be blocked how:
  IAM user        an inline policy that denies everything, and its access key switched off. Undo: delete the policy, switch the key on.
  role session    an inline policy that denies everything to sessions issued before now (what the IAM console calls "revoke active
                  sessions"). Fresh sessions still work, so applications recover, but a thief who can assume the role again can too.
  another account a bucket policy statement that denies that account, on the buckets it touched.
  anonymous       S3 Block Public Access on the buckets it read.
  root, AWS services: never blocked automatically."""
import fnmatch
import json
import shlex
import time
from sentinel_core.control_plane import FLAGS, risky
from sentinel_core.identity import classify

MODES = ("suggest", "approve", "auto")
QUARANTINE = "S3SentinelQuarantine"
SID_SSEC = "S3SentinelBlockSSEC"
SID_ACCOUNT = "S3SentinelDenyAccount"
PROTECTED_DEFAULT = ("*:root", "service:*", "anonymous", "*:assumed-role/OrganizationAccountAccessRole",
                     "*:assumed-role/AWSServiceRole*", "*:assumed-role/aws-service-role*", "*:assumed-role/AWSReservedSSO_*Admin*")
_TEXT = {text: key for key, (_, text) in FLAGS.items()}
PUT_OPS = ("PutObject", "CopyObject", "CompleteMultipartUpload", "PostObject")


def flags_of(alert) -> tuple:
    """(flags, habitual): the risky-change flags of an alert, from its stored flags or its reasons, and the ones this principal makes in
    normal operation (sentinel_core.risk words those 'habitual change')."""
    flags, habitual = set(alert.get("flags") or ()), set()
    for r in alert.get("reasons") or ():
        for kind in ("risky", "notable", "habitual"):
            head = f"RULE {kind} change: "
            if str(r).startswith(head) and (k := _TEXT.get(str(r)[len(head):])):
                flags.add(k)
                if kind == "habitual":
                    habitual.add(k)
    return flags, habitual


def _cli(service, op, params) -> str:
    out = ["aws", service, op.replace("_", "-")]
    for k, v in params.items():
        flag = "--" + "".join("-" + c.lower() if c.isupper() else c for c in k).lstrip("-")
        out += [flag, v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))]
    return " ".join(shlex.quote(str(x)) for x in out)


def call(service, op, **params) -> dict:
    return {"service": service, "op": op, "params": params}


def _action(id_, title, why, target, calls=(), undo=(), auto_ok=True, impact="", manual=""):
    simple = all(c["op"] not in COMPOSITE for c in list(calls) + list(undo))
    return {"id": id_, "title": title, "why": why, "target": target, "auto_ok": bool(auto_ok and calls), "impact": impact,
            "manual": manual, "calls": list(calls), "undo": list(undo),
            "cli": [_cli(c["service"], c["op"], c["params"]) for c in calls] if simple else [],
            "undo_cli": [_cli(c["service"], c["op"], c["params"]) for c in undo] if simple else []}


# composite operations: read, change one part, write back (sentinel_response.execute). The undo is filled in when they run.
COMPOSITE = ("add_bucket_policy_statement", "remove_bucket_policy_statement", "disable_lifecycle_rules", "restore_lifecycle",
             "block_public_access", "restore_public_access_block")


def _deny_all(since=None) -> str:
    st = {"Sid": QUARANTINE, "Effect": "Deny", "Action": "*", "Resource": "*"}
    if since:
        st["Condition"] = {"DateLessThan": {"aws:TokenIssueTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since))}}
    return json.dumps({"Version": "2012-10-17", "Statement": [st]}, separators=(",", ":"))


def _name(arn, marker):
    return str(arn).split(marker, 1)[1].split("/")[-1 if marker == ":user/" else 0] if marker in str(arn) else None


def _mine(records, principal):
    out = []
    for r in records or ():
        if not isinstance(r, dict) or r.get("errorCode"):
            continue
        if classify(r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {})[1] == principal:
            out.append(r)
    return out


def _bucket(r):
    rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    return rp.get("bucketName")


def _ssec(r):
    rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    ae = r.get("additionalEventData") if isinstance(r.get("additionalEventData"), dict) else {}
    return r.get("eventName") in PUT_OPS and (ae.get("SSEApplied") == "SSE_C" or
                                             "x-amz-server-side-encryption-customer-algorithm" in {str(k).lower() for k in rp})


def _rule_ids(r):
    rp = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    cfg = rp.get("LifecycleConfiguration") or {}
    rules = cfg.get("Rule", cfg.get("Rules", [])) if isinstance(cfg, dict) else []
    rules = rules if isinstance(rules, list) else [rules]
    return sorted({str(x.get("ID")) for x in rules if isinstance(x, dict) and x.get("ID")})


def contain(alert: dict, records=(), now=None) -> list:
    """Alert (principal, risk, reasons and/or flags, counters) + the CloudTrail records of that principal around it -> actions, most
    urgent first. Without records, only what the alert alone supports (blocking the identity; bucket fixes become manual steps)."""
    now = int(now or time.time())
    p = str(alert.get("principal") or "")
    mine = _mine(records, p)
    flags, habitual = flags_of(alert)
    for r in mine:
        flags |= risky(r)
    out = []
    # 1. stop the identity
    if ":user/" in p and (user := _name(p, ":user/")):
        out.append(_action("block_user", f"Block IAM user {user}", "Stops every further request made with this user's credentials.", p,
                           [call("iam", "put_user_policy", UserName=user, PolicyName=QUARANTINE, PolicyDocument=_deny_all())],
                           [call("iam", "delete_user_policy", UserName=user, PolicyName=QUARANTINE)],
                           impact="Anything that uses this user (a person or an application) stops working until the block is removed."))
        for key in sorted({str((r.get("userIdentity") or {}).get("accessKeyId")) for r in mine} - {"None", ""}):
            if key.startswith("AKIA"):
                out.append(_action("disable_key", f"Switch off access key {key[:8]}…", "The key that made these requests.", p,
                                   [call("iam", "update_access_key", UserName=user, AccessKeyId=key, Status="Inactive")],
                                   [call("iam", "update_access_key", UserName=user, AccessKeyId=key, Status="Active")],
                                   impact="Applications using this key must get a new one."))
    elif ":assumed-role/" in p and (role := _name(p, ":assumed-role/")):
        out.append(_action("revoke_sessions", f"Revoke the active sessions of role {role}",
                           "Stolen temporary credentials stop working; new sessions are allowed.", p,
                           [call("iam", "put_role_policy", RoleName=role, PolicyName=QUARANTINE, PolicyDocument=_deny_all(now))],
                           [call("iam", "delete_role_policy", RoleName=role, PolicyName=QUARANTINE)], auto_ok=False,
                           impact="Applications using this role fail until they fetch new credentials (usually within minutes). If the thief "
                                  "can assume the role again, also tighten its trust policy."))
    elif p.startswith("account:"):
        acct = p.split(":", 1)[1]
        for b in sorted({_bucket(r) for r in mine} - {None}):
            st = {"Sid": f"{SID_ACCOUNT}{acct}", "Effect": "Deny", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "s3:*",
                  "Resource": [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"]}
            out.append(_action("deny_account", f"Deny account {acct} on bucket {b}", "This other AWS account behaved unusually here.", b,
                               [call("s3", "add_bucket_policy_statement", Bucket=b, Statement=st)],
                               [call("s3", "remove_bucket_policy_statement", Bucket=b, Sid=st["Sid"])], auto_ok=False,
                               impact="A partner that legitimately uses this account loses access to the bucket."))
    elif ":root" in p or p == "root":
        out.append(_action("secure_root", "Secure the root user", "The root user cannot be limited by IAM policies.", p,
                           manual="Sign in as root, change the password, delete any root access keys and turn on MFA."))
    # 2. stop data loss that is already scheduled or prepared
    for r in mine:
        if "fast_expiry" in risky(r) and (b := _bucket(r)):
            ids = _rule_ids(r)
            out.append(_action("pause_lifecycle", f"Switch off lifecycle rule {', '.join(ids) or '(new)'} on {b}",
                               "This rule deletes data within days, including the old versions an undo needs.", b,
                               [call("s3", "disable_lifecycle_rules", Bucket=b, RuleIds=ids)], auto_ok="fast_expiry" not in habitual,
                               impact="Expiry rules set by this change stop until switched on again."))
    for b in sorted({_bucket(r) for r in mine if "versioning_off" in risky(r)} - {None}):
        out.append(_action("versioning_on", f"Turn versioning back on for {b}", "Without versioning, a deleted or overwritten file is gone.", b,
                           [call("s3", "put_bucket_versioning", Bucket=b, VersioningConfiguration={"Status": "Enabled"})],
                           [call("s3", "put_bucket_versioning", Bucket=b, VersioningConfiguration={"Status": "Suspended"})],
                           auto_ok="versioning_off" not in habitual))
    ssec = sorted({_bucket(r) for r in mine if _ssec(r)} - {None})
    for b in ssec:
        st = {"Sid": SID_SSEC, "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{b}/*",
              "Condition": {"Null": {"s3:x-amz-server-side-encryption-customer-algorithm": "false"}}}
        out.append(_action("block_ssec", f"Refuse customer-key encryption (SSE-C) on {b}",
                           "Ransomware re-encrypts files with its own key (the Codefinger attack). Nobody in this account needs it here.", b,
                           [call("s3", "add_bucket_policy_statement", Bucket=b, Statement=st)],
                           [call("s3", "remove_bucket_policy_statement", Bucket=b, Sid=SID_SSEC)],
                           auto_ok="ssec_copy" not in habitual, impact="Applications that encrypt with their own key (SSE-C) are refused."))
    if not ssec and ("ssec_copy" in flags or float((alert.get("counters") or {}).get("sse_c_count", 0) or 0) > 0):
        out.append(_action("block_ssec", "Refuse customer-key encryption (SSE-C)", "Files were re-encrypted with a customer-supplied key.", p,
                           manual="Add a bucket policy statement that denies s3:PutObject when s3:x-amz-server-side-encryption-customer-algorithm "
                                  "is present, on every bucket this identity wrote to (CloudTrail data events name them)."))
    public = {"public_acl", "public_policy", "block_public_off"}
    opened = sorted(({_bucket(r) for r in mine if risky(r) & public} | ({_bucket(r) for r in mine} if p == "anonymous" else set())) - {None})
    for b in opened:
        out.append(_action("block_public", f"Turn on S3 Block Public Access for {b}", "The bucket was opened to the internet.", b,
                           [call("s3", "block_public_access", Bucket=b)], auto_ok=not (flags & habitual & public),
                           impact="A website or download that is meant to be public stops working."))
    if p == "anonymous" and not opened:
        out.append(_action("block_public", "Close the bucket that anonymous visitors are reading", "Somebody without credentials is reading data.", p,
                           manual="Find the bucket in the CloudTrail records of these reads (or in S3's 'Publicly accessible' list), then turn on "
                                  "Block Public Access for it."))
    # 3. what needs a person
    manual = {"logging_off": "Turn access logging back on (the target bucket is in the earlier logging configuration or AWS Config).",
              "external_policy": "Remove the statement that grants another AWS account access (bucket policy).",
              "policy_removed": "Put the bucket policy back from AWS Config history.",
              "external_replication": "Remove the replication rule that copies data to another account.",
              "foreign_copy": "Find which objects were copied to another account's bucket: the data may be stolen.",
              "foreign_kms": "Re-encrypt with a key of your own; the other account can make the data unreadable.",
              "encryption_off": "Put default encryption back.", "mfa_delete_off": "Turn MFA delete back on (root only).",
              "lock_weakened": "Check object lock settings and legal holds.", "replication_changed": "Check the replication rules.",
              "lifecycle_removed": "Put the lifecycle rules back if they were needed.", "bucket_deleted": "Check which bucket was deleted."}
    for k in sorted(flags & set(manual)):
        out.append(_action("review_" + k, FLAGS[k][1][:1].upper() + FLAGS[k][1][1:], "A change no automatic action can safely reverse.", p, manual=manual[k]))
    return out


def protected(principal, patterns=()) -> bool:
    return any(fnmatch.fnmatchcase(str(principal), x) for x in tuple(PROTECTED_DEFAULT) + tuple(patterns or ()))


def guard(actions, alert, mode="suggest", patterns=(), allow_roles=False) -> list:
    """Give every action a status: suggested (a person decides), waiting (needs approval), run (may run now), skipped (protected)."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    flags, habitual = flags_of(alert)
    risky_change = any(FLAGS.get(k, ("", ""))[0] == "critical" for k in flags - habitual)
    sure = alert.get("risk") == "high" or risky_change
    out = []
    for a in actions:
        a = dict(a)
        identity = a["id"] in ("block_user", "disable_key", "revoke_sessions")
        if not a["calls"]:
            a["status"], a["note"] = "suggested", "a person has to do this"
        elif identity and protected(alert.get("principal"), patterns):
            a["status"], a["note"] = "skipped", "this identity is on the protected list"
        elif mode == "suggest":
            a["status"], a["note"] = "suggested", ""
        elif mode == "approve":
            a["status"], a["note"] = "waiting", "waiting for approval"
        elif not sure:
            a["status"], a["note"] = "waiting", "medium risk: automatic actions need a high-risk alert or a risky change"
        elif not (a["auto_ok"] or (allow_roles and a["id"] == "revoke_sessions")):
            a["status"], a["note"] = "waiting", "this action always needs approval"
        else:
            a["status"], a["note"] = "run", ""
        out.append(a)
    return out
