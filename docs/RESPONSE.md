# Response: block the attacker, then undo the damage (8 December 2026)

Detection tells you something is wrong. Response decides what happens next, in two parts:

1. **Containment** (minutes): stop the identity that is attacking, and switch off what it set up to destroy data.
2. **Recovery** (when a person is ready): put every damaged file back to the version it had before the attack.

The detection code and the models are not touched: everything here lives in `sentinel_response/` (shared logic),
`lambda_response/` (the AWS function) and `scripts/respond.py` (the command line). It reads alerts and CloudTrail records only.

## Containment

| What the attacker is | What is done | Undo |
|---|---|---|
| IAM user (stolen access key) | Inline policy `S3SentinelQuarantine` that denies everything, and the key that made the requests switched off | Delete the policy, switch the key on |
| Role session (stolen temporary credentials) | Deny everything to sessions issued before now (what the IAM console calls "revoke active sessions") | Delete the policy |
| Another AWS account | A bucket policy statement that denies it, on the buckets it touched | Remove that statement |
| Anonymous (a bucket was opened) | S3 Block Public Access on that bucket | Put the previous setting back |
| Root, AWS services | Never blocked automatically; root gets a manual checklist | - |

Bucket fixes, from what the attacker did:

| The attacker... | Fix |
|---|---|
| set a lifecycle rule that deletes data within days (the Codefinger ransomware step) | that rule switched off; others untouched |
| suspended versioning | versioning on again |
| re-encrypted files with its own key (SSE-C) | a bucket policy statement that refuses SSE-C writes |
| opened a bucket to the internet | Block Public Access on |
| disabled logging, gave another account access, replicated data away... | a manual step, with the exact change named |

Composite fixes read the current setting first and change only their own part: the undo puts back exactly what was there.

### Three modes (`ResponseMode` in `infra/template.yaml`)

* **suggest** (the default): the alert e-mail lists the actions with the AWS CLI commands that carry them out and undo them. The function
  has no permission to change anything.
* **approve**: each action gets a link, valid for 30 minutes and usable once. The link opens a page with a button; only the button acts,
  so e-mail scanners that open links approve nothing.
* **auto**: acts at once, within guardrails:
  * only for a high-risk alert, or a risky change this identity never makes in normal work (ML alone at medium risk waits for a person);
  * never for an identity on `ProtectedPrincipals` (and never root, AWS services, `OrganizationAccountAccessRole`, AWS SSO admin roles,
    or the function's own role);
  * never revokes role sessions unless `AllowRoleBlocking` is `true` (applications using the role fail until they renew credentials);
  * at most `MaxAutoActionsPerHour` actions an hour; the same action on the same target once an hour, however many alerts repeat.

Every action is written to the response table (DynamoDB, kept 30 days) before anything happens, with the exact calls that undo it.

### Timing

The block takes effect about 4 minutes after the minute in which the attack started: the scorer waits `SettleSeconds` (120) for late
CloudTrail events, then runs once a minute; the response function and IAM add seconds. Measure your CloudTrail delivery delay before
relying on this.

### Limits

* Bucket fixes need the bucket's name. The function finds it in the identity's management events (CloudTrail `LookupEvents`: policy,
  lifecycle, versioning, public access). SSE-C writes are data events, which `LookupEvents` does not return: in AWS, the SSE-C bucket fix
  becomes a manual step unless the records are supplied (`scripts/respond.py contain --records`). Blocking the identity stops further
  SSE-C writes either way.
* Blocking a stolen user also stops the real person or application behind it: it needs new credentials.
* A thief who can assume a role again gets fresh sessions: also tighten the role's trust policy.

## Recovery: the undo plan

`scripts/respond.py plan` reads CloudTrail records (downloaded trail files) and lists, per file, what the attacker did and the moment of
its first damaging call. `scripts/respond.py restore` then looks at each file's versions and makes the exact calls:

| What happened | What restore does |
|---|---|
| deleted | removes the delete markers placed since the attack, so the earlier version is current again |
| overwritten or re-encrypted (SSE-C) | copies the last version from before the attack back on top; the attacker's versions stay, as evidence |
| new file from the attacker (encrypted copy, ransom note) | listed for review; deleted only with `--remove-new` (a delete marker, reversible) |
| every earlier version destroyed (version purge) | **lost from S3**: restore it from a backup |
| bucket not versioned | **lost from S3**: restore it from a backup |
| someone else wrote the file after the attacker | left for a person to decide |

```
python scripts/respond.py plan --records trail-logs/ --principal arn:aws:iam::123456789012:user/name --out plan.json
python scripts/respond.py restore --plan plan.json             # dry run: the exact calls, nothing changes
python scripts/respond.py restore --plan plan.json --execute   # asks you to type RESTORE; writes a log next to the plan
```

Restore is never automatic. It needs `s3:ListBucketVersions`, `s3:GetObjectVersion`, `s3:PutObject` and `s3:DeleteObjectVersion`.
After it runs, each restored file is checked against the version it was meant to bring back. Running it twice does nothing the second time
for files whose content S3 can compare (not KMS-encrypted, not uploaded in parts); others get one more identical copy.
The plan also lists the files the attacker **read** (possibly stolen), by folder, and the time from which an attacker's lifecycle rule lets
S3 delete old versions for good (the deadline for the undo).

Versioning is what makes the undo possible: turn it on for every bucket that matters, and keep a backup (AWS Backup or replication to
another account) for what versioning cannot save.

## In the console (simulated)

Live monitor: choose **When an alert fires** (Suggest actions, Ask me first, Act automatically). Each identity that raises an alert gets an
incident: the actions and their status, the AWS CLI commands, and after a block, how much of its later activity was refused (attack minutes
and its normal work counted apart). **Undo plan** replays the identity's recorded attack on a simulated copy of the account, carries out the
plan, checks every file, and compares with what would have happened without the block. Nothing contacts AWS.

On laboratory F7 (17 recorded attacks with real tools), every damaged file is put back except after the version purge, where S3 has
nothing left; blocking that identity early saved its versions (the developer incident in the replay: 163 files saved from loss).
That is a laboratory, with files assumed to exist before the attack: see `sentinel_response/sim.py`.

## Tested (`tests/test_response.py`)

The right block for each identity; bucket fixes follow the attacker's calls; the guardrails (medium risk waits, a habitual change waits,
protected identities skipped, roles wait unless allowed); every action and its undo against emulated AWS (moto), with the owner's own
policy statement and lifecycle rule left exactly as they were; the undo plan on emulated S3 (overwrite, SSE-C, delete, version purge,
ransom note, a later write by the owner) and the console's simulated account giving the same answers; every laboratory attack undone or
honestly reported lost; the Response Lambda in auto mode (blocks, writes the audit trail, does not act twice, keeps the hourly limit) and in
approve mode (opening the link changes nothing, a wrong token, an expired link and a second approval are refused); the template passes
cfn-lint. `tests/test_webapp.py` runs the laboratory replay in auto mode through the console's API.
