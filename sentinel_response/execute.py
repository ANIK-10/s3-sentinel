"""Carry out containment actions (sentinel_response.playbook) and undo them, through boto3 clients in AWS or the simulated clients of
sentinel_response.sim in the console and the tests. Same code either way.

Composite operations read the current setting first and change only their own part (one bucket policy statement, the attacker's lifecycle
rules), so their undo puts back exactly what was there before. In a dry run the reads still happen, nothing is written."""
import json
from .playbook import COMPOSITE, call

PUBLIC_BLOCK = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


def code(e) -> str:
    return (getattr(e, "response", None) or {}).get("Error", {}).get("Code") or type(e).__name__


class Executor:
    def __init__(self, clients: dict, dry_run: bool = True):
        self.c, self.dry = clients, dry_run

    def run(self, action: dict) -> dict:
        """-> id, ok, error, dry_run, done (the calls made), undo (the calls that reverse exactly what was done, in order)."""
        done, undo = [], []
        for c in action.get("calls") or ():
            try:
                u = self.one(c)
            except Exception as e:                               # report and stop: later calls of the action are not made
                return dict(id=action["id"], ok=False, error=f"{c['op']}: {code(e)}: {e}", dry_run=self.dry, done=done,
                            undo=undo or (action.get("undo") if done else []))
            done.append(c)
            undo = (u if c["op"] in COMPOSITE else []) + undo
        if not any(c["op"] in COMPOSITE for c in done):
            undo = list(action.get("undo") or ())
        return dict(id=action["id"], ok=True, error=None, dry_run=self.dry, done=done, undo=undo)

    def undo(self, calls) -> list:
        out = []
        for c in calls or ():
            try:
                self.one(c)
                out.append(dict(op=c["op"], ok=True))
            except Exception as e:
                out.append(dict(op=c["op"], ok=False, error=f"{code(e)}: {e}"))
        return out

    # ---- one call ----
    def one(self, c) -> list:
        svc, op, p = c["service"], c["op"], dict(c["params"])
        cl = self.c[svc]
        if op not in COMPOSITE:
            if not self.dry:
                getattr(cl, op)(**p)
            return []
        b = p["Bucket"]
        if op == "add_bucket_policy_statement":
            doc = self._policy(cl, b)
            st = p["Statement"]
            doc["Statement"] = [s for s in doc["Statement"] if s.get("Sid") != st["Sid"]] + [st]
            if not self.dry:
                cl.put_bucket_policy(Bucket=b, Policy=json.dumps(doc))
            return [call("s3", "remove_bucket_policy_statement", Bucket=b, Sid=st["Sid"])]
        if op == "remove_bucket_policy_statement":
            doc = self._policy(cl, b)
            keep = [s for s in doc["Statement"] if s.get("Sid") != p["Sid"]]
            if not self.dry and len(keep) != len(doc["Statement"]):
                if keep:
                    cl.put_bucket_policy(Bucket=b, Policy=json.dumps(dict(doc, Statement=keep)))
                else:
                    cl.delete_bucket_policy(Bucket=b)
            return []
        if op == "disable_lifecycle_rules":
            cur = self._lifecycle(cl, b)
            ids = set(p.get("RuleIds") or ())
            new = [dict(r, Status="Disabled") if r.get("Status") == "Enabled" and (not ids or r.get("ID") in ids) else r for r in cur]
            if not self.dry and new != cur:
                cl.put_bucket_lifecycle_configuration(Bucket=b, LifecycleConfiguration={"Rules": new})
            return [call("s3", "restore_lifecycle", Bucket=b, Rules=cur)]
        if op == "restore_lifecycle":
            if not self.dry:
                if p.get("Rules"):
                    cl.put_bucket_lifecycle_configuration(Bucket=b, LifecycleConfiguration={"Rules": p["Rules"]})
                else:
                    cl.delete_bucket_lifecycle(Bucket=b)
            return []
        if op == "block_public_access":
            try:
                cur = cl.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"]
            except Exception as e:
                if code(e) != "NoSuchPublicAccessBlockConfiguration":
                    raise
                cur = None
            if not self.dry:
                cl.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration=dict(PUBLIC_BLOCK))
            return [call("s3", "restore_public_access_block", Bucket=b, Configuration=cur)]
        if op == "restore_public_access_block":
            if not self.dry:
                if p.get("Configuration"):
                    cl.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration=p["Configuration"])
                else:
                    cl.delete_public_access_block(Bucket=b)
            return []
        raise ValueError(f"unknown operation {op}")

    @staticmethod
    def _policy(cl, b) -> dict:
        try:
            doc = json.loads(cl.get_bucket_policy(Bucket=b)["Policy"])
        except Exception as e:
            if code(e) != "NoSuchBucketPolicy":
                raise
            doc = {"Version": "2012-10-17", "Statement": []}
        st = doc.get("Statement") or []
        doc["Statement"] = st if isinstance(st, list) else [st]
        return doc

    @staticmethod
    def _lifecycle(cl, b) -> list:
        try:
            return cl.get_bucket_lifecycle_configuration(Bucket=b).get("Rules") or []
        except Exception as e:
            if code(e) != "NoSuchLifecycleConfiguration":
                raise
            return []
