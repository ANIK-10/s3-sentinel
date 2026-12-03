# Datasets for training S3 Sentinel

The model needs **CloudTrail S3 *data* events** (`GetObject`, `PutObject`, `DeleteObject`, ...), not management
events. In CloudTrail these are marked `"eventCategory": "Data"` / `"managementEvent": false`.

This is the single biggest constraint on public data: **most public "CloudTrail datasets" are management events
only** (IAM, EC2, CloudTrail config), because S3 data events are high-volume and off by default.

**Loading successfully is not enough.** `normalize_event` keys off `eventSource == "s3.amazonaws.com"` and does
*not* require `eventCategory == "Data"`, so bucket-level calls (`ListBuckets`, `GetBucketAcl`, `CreateBucket`)
load happily and land in `recon_count` / `admin_count`. A dataset can therefore report tens of thousands of
events while containing **zero** object-level operations - flaws.cloud below does exactly that. Check the
counters, not the event count:

```sh
python -c "
from training.logs import load_events
df = load_events(['PATH'])
print(len(df), 'events')
print({c: int(df[c].sum()) for c in ('get_count','put_count','delete_count','recon_count','denied_count')})"
```

If `get_count`, `put_count` and `delete_count` are all zero, the trail never had S3 data events enabled and the
dataset cannot teach exfiltration, ransomware or mass-delete behaviour no matter how large it is. If the load
raises `no S3 events found`, there are no S3 events at all.

## 1. Your own account's logs - the only source that really works

Everything else on this page is for exercising the pipeline. A model that will actually run as a security control
must be trained on **weeks of your own account's normal S3 data events**, because the features are relative to
*your* principals' own habits (`z_*`, `nov_*`, `mix_shift`). A model trained on someone else's account
learns their ARNs and their traffic levels, so every one of your principals falls back to the global baseline.

```sh
python scripts/collect_aws.py plan   --buckets my-bucket        # changes nothing
python scripts/collect_aws.py enable --buckets my-bucket --yes  # new trail + private log bucket
python scripts/collect_aws.py train                             # after 14 days: fits the universal model AND trains one from scratch
```

Do not run `aws cloudtrail put-event-selectors` on an existing trail to add data events: it REPLACES the trail's
selectors, so it can silently stop management-event logging. The script uses its own trail instead.

Use `--trim 0.01` if the history might already contain an attack. Aim for **at least ~2 weeks**; thresholds are
quantiles of the normal-score distribution, and the `HOUR_MIN_WINDOWS` hour profile needs enough windows per
principal to be trusted. Mind the cost: S3 data events are billed per event.

## 2. Public datasets - what is actually in them

Fetch them all with the included script, which also prints what each one may honestly be used for:

```sh
python scripts/fetch_datasets.py            # list the sources
python scripts/fetch_datasets.py --all      # download into raw/<name>/
```

Every row below was **measured** by loading the file through `training/logs.py` and `training/windows.py`,
not taken from the dataset's own description. `ev` = S3 events the loader accepted, `win` = 1-minute windows.

| Dataset | Measured | Object-level GET/PUT/DELETE? | Honest use |
|---|---|---|---|
| **[ArielCyber `cloud_log_sampling`](https://github.com/ArielCyber/cloud_log_sampling)** | 662 benign + 40 labelled real attack windows | **Yes** | **The only public source that can train this model.** Small; one foreign account; 40 attack windows is too few for a stable estimate |
| **[flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/)** (Summit Route) | 76,117 unique ev (87,991 before removing exact duplicates) / **11,944 win** / 62 principals / 3.5 years | **No - zero** | Recon and denied-probe traffic. Two identities produce 88% of the windows, so its hour-of-day curve is not evidence of normal working hours |
| **[OTRF honeypot bucket](https://github.com/OTRF/Security-Datasets)** `discovery/aws_s3_honeybucketlogs` | 301 ev / 294 win / 8 principals (284 events anonymous, 17 from other accounts) | 4 PutObject; the rest HeadBucket / ListObjects | Real probes of an exposed bucket. The CSV and zip load directly |
| **[Splunk `attack_data`](https://github.com/splunk/attack_data)** `T1530/aws_exfil_high_no_getobject` | 100 ev / **1 win** | Yes (100 GET) | Positive test case only. One principal, one minute, zero benign background |
| Splunk `T1486/s3_file_encryption` | 2 ev / 1 win | Yes (CopyObject + SSE-KMS) | Positive test case for the `kms_reencrypt` scenario |
| Splunk `T1485/decommissioned_buckets` | 4 unique ev / 2 win | Bucket-level | Positive test case |
| Splunk `T1537/aws_snapshot_exfil` | **rejected** | None | Useless here - EC2 snapshots, no S3 events at all |
| OTRF `collection/ec2_proxy_s3_exfiltration` | 11 ev / 5 win | Yes (2 GET, 7 List) | Positive test case. Logstash export (`@timestamp`, no `eventTime`), read by `training/adapters.py` |

Two practical traps:

* **Splunk's files are Git LFS pointers.** `raw.githubusercontent.com` serves a 130-byte pointer stub, not the
  data. Use `media.githubusercontent.com/media/splunk/attack_data/master/...`, which `fetch_datasets.py` does.
* **A dataset named after S3 exfiltration may contain no S3 data events.** `T1537` is named for
  exfiltration but contains only EC2 snapshot calls. Always verify before trusting a dataset:

```sh
python -c "from training.logs import load_events; print(len(load_events(['raw/NAME'])))"
```

### Evaluation sources added for contract 1.3

`python scripts/fetch_datasets.py panther invictus suzaku botsv3` (about 600 MB, kept as archives in `raw/_dl`, read in place).

| Source | Measured | Use |
|---|---|---|
| [Panther](https://github.com/panther-labs/panther-analysis) rule tests | 59 S3 events, 16 rules | Risky-change rules: 17 of 21 recognised, 4 false hits (3 are other risky events) |
| [Invictus IR](https://github.com/invictus-ir/aws_dataset) | 271 S3 events, real account, Stratus Red Team | Two real control-plane attacks. Terraform set-up carries the tool's user agent too |
| [Suzaku samples](https://github.com/Yamato-Security/suzaku-sample-data), SANS 504 lab | 4 days, real account | Normal data only: the attack came before S3 data events were switched on; the 1,168 reads are the owner's own log download |
| [Splunk BOTSv3](https://github.com/splunk/botsv3) | 912 CloudTrail S3 events, 1,278 access-log lines, one day | One bucket opened to the public; normal staff and tools |
| `training/redteam_lab.py`, `training/redteam_lab_f6.py` | 84 + 304 recordings | Real tools against a local server. Not real users |

All of them have been scored and are **spent**: from now on they are development data. `training/lab_eval.py` scores a lab without replaying test recordings
while learning; the first lab evaluation (`final_eval.py`, F5) did replay them and its false-alarm figure is invalid.

### Training on every dataset (2 December 2026)

`training/realdata.py` turns every local source into training material in the same form as a virtual account (habits learned from its earlier,
attack-free windows; its own labelled attacks, the laboratory attack recordings and every other source's real attacks replayed on its users and on a
stranger). Each attack row remembers its source, so a source can be left out completely.

```sh
python training/realdata.py study --cache SCRATCH --out reports_universal/alldata_study.json      # 17 models, each source left out in turn
python training/realdata.py train --cache SCRATCH --out artifacts/universal_v3 --contract 1.4 --where own --share 0.35 --real v3_real_own.pkl
```

Measured (leave one source out, `reports_universal/S3_Sentinel_All_Data_Report.pdf`): on the four real sources every alert is the same with or without
real data; on the three laboratories the intruder is caught more often (development 80 % to 93 %, F5 84 % to 93 %, F6 70 % to 74 %), but those
laboratories share their author. Real accounts add about 2,850 normal windows against 110,000 generated ones: too few to teach the model anything new.
SANS has no scored minute (all log delivery) and Invictus 14 windows; they contribute one attack or nothing.

A new search for public S3 data events (2 December 2026) found one more source: the [flAWS2 logs](http://flaws2.cloud) (public bucket `flaws2-logs`,
35 events, 22 of them S3, two calls made with stolen role credentials). It was kept out of training and scored once: v2 and v3 both miss the two
single listing calls. Splunk `attack_data` and OTRF had no new S3 sets; a third-party generator was not usable (its only S3 attack is one scripted
download, without bucket names).

### What flaws.cloud is for

It exercises recon, denied and admin counters on real traffic. It is a public CTF whose users are largely attackers,
so it is neither a clean normal baseline nor a measure of detection quality.

### Two traps found by actually benchmarking flaws.cloud

Running `training/benchmark.py` against it produced a report where the supervised models (stage 2,
two-stage, hgb) and OC-SVM scored 1.0 recall, and both stage-2 models scored 1.0 on every leave-one-scenario-out test.
(iforest scored 0.344, rules 0.715, maxz 0.538, lof 0.) The perfect scores are an artefact of the data:

1. **The simulated attacks are trivially separable on this dataset.** flaws.cloud has 0 of 11,944 benign windows
   with any `get_count` / `put_count` / `delete_count`, while the simulator injects attacks that add exactly those
   counters - 4,380 of 4,503 attack windows (97.3%) have them. A single threshold
   `get + put + delete > 0` separates 97.3% of attacks with **zero** false positives. The models are not detecting
   behaviour; they are reading a feature that is constant zero in benign data by construction.
   **Never quote simulated numbers from a dataset whose benign half cannot exercise the attacked counters.**

2. **Training on flaws.cloud silently disables a critical rule.** `risk.py` fires
   `RULE anonymous access` only when `art.m["anonymous_ok"]` is `False`, i.e. when anonymous access was never
   seen in normal data. flaws.cloud contains 1,125 real anonymous events, so training on it sets
   `anonymous_ok = True` and the rule is switched off permanently:

   | artifact | trained on | `anonymous_ok` | anonymous critical rule |
   |---|---|---|---|
   | `artifacts/v2` | ArielCyber | `False` | **active** |
   | `artifacts/flaws` | flaws.cloud | `True` | **disabled** |

   This is visible in the real-label table: against 294 real anonymous scanner windows from the honeypot bucket,
   `rules only` scored **0.0 recall**. If your own account has any legitimate anonymous access (a public website
   bucket, for instance), training on it will disable this rule the same way - check `anonymous_ok` in your
   manifest after every training run.

Also note that the real-label table there scores 294 attack windows out of 294, with no benign windows at all, so
its precision (1.0) and FPR (0.0) are arithmetic artefacts. Only recall means anything:
OC-SVM 0.694, stage2-logistic 0.466, **stage2-forest 0.095**, and iforest / rules / maxz 0.0. With `anonymous_ok` forced
to False the same artifact's rules hit 278 of the 294 windows. `training/pipeline.py` therefore keeps the rule on
unless you pass `--anonymous auto` or `--anonymous allow`.

## Training on these datasets, or on any future data

```sh
python training/pipeline.py                                          # every dataset in configs/pipeline.json
python training/pipeline.py --check --data my_logs/ --name mycompany # audit only
python training/pipeline.py --data my_logs/ --name mycompany         # audit, train, test, report
```

It reads CloudTrail JSON / JSONL / gz / zip, Logstash exports, log-shipper wrappers, Athena-style CSV and S3 server
access logs; removes duplicate events; audits what the data can teach; keeps the anonymous rule on; and writes the
verdict into the manifest. `quality.deployable` is true only for READY data (2000+ normal windows, 14+ active days, all 7
weekdays, and normal GET, PUT and DELETE traffic) whose model also passes the clock and identity checks described in the README. The Lambda does not enforce this flag; check it before you pin a model.
Access logs carry no SSE-C information, so a model trained on them cannot learn that signal.

## 3. Generate labelled attacks in your own account - the best positives

Because public attack data is scarce, generate attacks against *your* benign baseline. This is the only way to get
positives that share your account's principals, buckets and traffic shape.

* **[Stratus Red Team](https://github.com/DataDog/stratus-red-team)** (Datadog) — granular, self-cleaning attack
  techniques, including S3 exfiltration, ransomware-style re-encryption and bucket tampering. Each `detonate` is
  timestamped, so you get exact attack labels. Pair with
  [cloud-siem-aws-threat-emulation](https://github.com/datadog/cloud-siem-aws-threat-emulation).
* **[CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat)** (Rhino Security Labs) — deliberately vulnerable
  AWS scenarios; play through them and keep the trail.
* **[Amazon GuardDuty sample findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)** —
  for comparing alerting behaviour, not for features.

**Run these only in an isolated test account you own.** Never against production or an account you lack written
authorisation for.

## 4. Already built in: the simulator

`training/simulator.py` injects 12 attack scenarios into *your* benign windows (SSE-C overwrite, in-place KMS
re-encrypt, mass delete, exfil, recon, anonymous access, and the hard `sub_baseline_*` "low and slow" cases). This
is what stage 2 trains on, and it needs no external data.

Its limit is stated plainly in the main README: simulated attacks are volume anomalies by construction, so they
flatter volume-based detectors and did **not** resemble the ArielCyber dataset's real attacks. Treat simulator
recall as an upper bound, and never quote it as evidence against a real attacker.

## Choosing a split

Use `configs/datasets.json` with `"split": "blocks"` (contiguous time blocks) or a time hold-out, never a random
row split: windows of the same principal minutes apart are highly correlated, and random splits leak the answer
across the boundary and overstate recall.
