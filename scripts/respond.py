"""Respond to an S3 Sentinel alert: block the attacker, then put the damaged files back.

  python scripts/respond.py contain  --alert alert.json [--records trail-logs/]          # the actions and their AWS CLI commands
  python scripts/respond.py plan     --records trail-logs/ --principal ARN --out plan.json  # what was damaged, from CloudTrail only
  python scripts/respond.py restore  --plan plan.json                                     # dry run: the exact calls, changes nothing
  python scripts/respond.py restore  --plan plan.json --execute                           # puts the files back (asks you to confirm)
  python scripts/respond.py simulate --records trail-logs/ --principal ARN [--block-at 2026-12-02T09:40:00Z]

contain, plan and simulate never contact AWS. restore uses the standard AWS credentials (aws configure / AWS_PROFILE) and needs
s3:ListBucketVersions, s3:GetObjectVersion, s3:PutObject (and s3:DeleteObjectVersion to remove delete markers). In a versioned bucket
every call it makes can itself be undone: a copied-back version can be deleted, a removed delete marker can be put back by deleting
the file again. Everything it does is written next to the plan (PLAN.restore-<time>.json)."""
import argparse
import collections
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sentinel_core.events import parse_ts
from sentinel_response import playbook as P, restore as R, sim


def load_records(paths):
    from training.logs import _expand, _read
    out = []
    for p in _expand(paths):
        out += [r for r in _read(p) if r.get("eventSource") in ("s3.amazonaws.com", None)]
    return out


def _ts(s):
    return None if s is None else parse_ts(s)


def _gb(n):
    return f"{n / 1e9:.2f} GB" if n >= 1e8 else f"{n / 1e6:.1f} MB" if n >= 1e5 else f"{n:,} bytes"


def cmd_contain(a):
    with open(a.alert, encoding="utf-8-sig") as f:
        alert = json.load(f)
    records = load_records(a.records) if a.records else []
    acts = P.guard(P.contain(alert, records), alert, a.mode, a.protect or ())
    print(f"{len(acts)} actions for {alert.get('principal')} ({alert.get('risk')} risk), mode {a.mode}:\n")
    label = {"run": "automatic in this mode", "waiting": "needs approval", "suggested": "suggested", "skipped": "skipped: protected"}
    for x in acts:
        print(f"[{label.get(x['status'], x['status'])}] {x['title']}\n  why: {x['why']}" + (f"\n  impact: {x['impact']}" if x["impact"] else "") +
              (f"\n  note: {x['note']}" if x.get("note") else ""))
        if x["manual"]:
            print(f"  by hand: {x['manual']}")
        for c in x["cli"]:
            print(f"  run:  {c}")
        for c in x["undo_cli"]:
            print(f"  undo: {c}")
        if x["calls"] and not x["cli"]:
            print("  (reads the current setting first: carried out by the Response Lambda or by the console)")
        print()


def show_plan(plan, steps=None):
    s = plan["summary"]
    print(f"Identity: {plan['principal']}")
    if plan["first"]:
        print(f"Activity: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(plan['first']))} to "
              f"{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(plan['last']))}")
    print(f"Files written or deleted: {s['files']:,} (deleted {s['deleted']:,}, overwritten or created {s['overwritten']:,}, re-encrypted "
          f"{s['reencrypted']:,}, versions destroyed {s['destroyed']:,}, changed by someone else since {s['conflicts']:,})")
    print(f"Read (possibly stolen): {s['exposed_files']:,} files, {_gb(s['exposed_bytes'])}")
    for e in plan["exposed"][:8]:
        print(f"    {e['bucket']}/{e['folder']}: {e['files']:,} files")
    for c in plan["config"]:
        print(f"Setting changed: {c['event']} on {c['bucket']}: {'; '.join(c['what']) or '-'}")
    if steps:
        print("Per file: " + ", ".join(f"{k} {v:,}" for k, v in collections.Counter(x["status"] for x in steps).most_common()))
    print("\nWhat to do, in order:")
    for i, t in enumerate(R.steps_text(plan, steps), 1):
        print(f"  {i}. {t}")


def cmd_plan(a):
    plan = R.damage(load_records(a.records), a.principal, _ts(a.since), _ts(a.until))
    show_plan(plan)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=1)
        print(f"\nPlan written to {a.out}")


def cmd_restore(a):
    import boto3
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    s3 = boto3.client("s3", region_name=a.region) if a.region else boto3.client("s3")
    steps = R.resolve(plan, s3, remove_new=a.remove_new)
    show_plan(plan, steps)
    calls = [c for x in steps for c in x["calls"]]
    print(f"\n{len(calls):,} calls to make:")
    for x in steps[:15]:
        for c in x["calls"]:
            print(f"  {c['op']} {json.dumps(c['params'], default=str)}")
    if len(calls) > 15:
        print("  …")
    if not a.execute:
        print("\nDry run: nothing was changed. Add --execute to make these calls.")
        return
    if not a.yes and input(f"\nType RESTORE to make {len(calls):,} calls in your AWS account: ").strip() != "RESTORE":
        print("Not confirmed: nothing was changed.")
        return
    res = R.execute(steps, s3, dry_run=False)
    log = os.path.splitext(a.plan)[0] + f".restore-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json"
    with open(log, "w", encoding="utf-8") as f:
        json.dump(dict(plan=a.plan, result=res, steps=steps), f, indent=1, default=str)
    print(f"\nDone: {res['checked']:,} files checked back to their earlier version; {len(res['errors']):,} problems. Log: {log}")
    for e in res["errors"][:20]:
        print(f"  {e['bucket']}/{e['key']}: {e['op']}: {e['error']}")


def cmd_simulate(a):
    s = sim.simulate(load_records(a.records), a.principal, _ts(a.block_at), a.remove_new)
    if not s.get("plan"):
        sys.exit(s.get("reason"))
    show_plan(s["plan"], s["steps"])
    print(f"\nSimulation: {s['requests']:,} requests by this identity, {s['refused']:,} refused after the block; "
          f"{s['damaged']:,} of {s['files_before']:,} existing files damaged; after the undo {s['intact_after']:,} are back as they were.")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("contain", help="the containment actions for an alert (from the alert e-mail's JSON)")
    c.add_argument("--alert", required=True)
    c.add_argument("--records", nargs="*")
    c.add_argument("--mode", choices=P.MODES, default="suggest")
    c.add_argument("--protect", nargs="*", help="identities never blocked, wildcards allowed")
    p = sub.add_parser("plan", help="what was damaged, from CloudTrail files")
    p.add_argument("--records", nargs="+", required=True)
    p.add_argument("--principal", required=True, help="as in the alert, e.g. arn:aws:iam::123456789012:user/name")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--out")
    r = sub.add_parser("restore", help="put the damaged files back (dry run unless --execute)")
    r.add_argument("--plan", required=True)
    r.add_argument("--execute", action="store_true")
    r.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    r.add_argument("--remove-new", action="store_true", help="also delete the attacker's new files (a delete marker: reversible)")
    r.add_argument("--region")
    s = sub.add_parser("simulate", help="replay the attack on a simulated bucket and undo it")
    s.add_argument("--records", nargs="+", required=True)
    s.add_argument("--principal", required=True)
    s.add_argument("--block-at")
    s.add_argument("--remove-new", action="store_true")
    a = ap.parse_args(argv)
    {"contain": cmd_contain, "plan": cmd_plan, "restore": cmd_restore, "simulate": cmd_simulate}[a.cmd](a)


if __name__ == "__main__":
    main()
