# S3 Sentinel - the blue boxes (ML scoring path)

| Blue box in your diagram | Where it is |
|---|---|
| Offline training (laptop) | `training/train_offline.py` |
| Private S3 bucket: trained model | `infra/template.yaml` (ModelBucket) - artifact is `model.npz` + `manifest.json`, **no pickle/joblib** |
| NEW: ML Scoring Lambda (Isolation Forest -> anomaly score) | `lambda_fn/ml_scoring_handler.py` + `sentinel_core/iforest.py` (numpy only) |
| Risk Decision (rules + ML) | `sentinel_core/risk.py` |
| "Feature extraction requires additional implementation" | `sentinel_core/events.py` (for the EXISTING Behaviour Detector Lambda) + `sentinel_core/contract.py` |
| Response: block the attacker, undo the damage | `sentinel_response/` + `lambda_response/handler.py` (Response Lambda) + `scripts/respond.py`: **docs/RESPONSE.md** |

## The one idea that prevents the classic failure
`sentinel_core/contract.py` is the **feature contract**. The existing Lambda writes exactly those counters to DynamoDB;
training builds the same counters from CloudTrail logs; the scoring Lambda computes features with the **same function**
(`sentinel_core/features.py`) training used. Tests prove the counters match (below).

## Working together (3 December 2026)
The code is on GitHub (private: github.com/ANIK-10/s3-sentinel). Everyone works on a branch and opens a pull request; GitHub runs
every test on it (the **tests** check), and only `main` counts. **CONTRIBUTING.md** is the page for anyone who changes code or trains
models: setup on Windows, macOS or Linux, the pull-request routine, the rules that keep results honest, and what must never be committed.
The free setup in use: this laptop is the hub (console and datasets download over Tailscale, below: "Friends anywhere: Tailscale"),
and everyone trains on their own computer. **docs/SERVER.md** is the step up, one shared Linux server (Ubuntu 24.04) for the group: everyone gets their own login, the datasets live in
one place (`/srv/s3sentinel/data`), and only devices in the group's Tailscale network can reach it, including the console
(`./start_console.sh --tailscale`). The scripts it uses are tested on a fresh Ubuntu machine by the **server setup** check.

**Google Colab** (6 December 2026), for anyone whose computer is slow or cannot install Python:
[open notebooks/train_in_colab.ipynb in Colab](https://colab.research.google.com/github/ANIK-10/s3-sentinel/blob/main/notebooks/train_in_colab.ipynb)
(the first time, Colab asks to be allowed to read your private GitHub repositories). It downloads the code with a read-only token
kept in Colab's Secrets, takes the datasets file from your Google Drive, runs one job (`tests`, `benchmark` or `universal`) and saves
the log, `run_info.json` (commit, package versions, time) and the reports to your Drive. It never pushes anything. The steps after
downloading the code are in `scripts/colab_run.py` (also usable on any computer) and tested in `tests/test_colab_run.py`.

## Local console: a website on this computer (3 December 2026)
Double-click `start_console.bat`, or run `.venv\Scripts\python webapp\server.py --open`, then open **http://127.0.0.1:8765**.

| Tab | What it does |
|---|---|
| Overview | The recommended model, whether anything is ready to deploy (not yet), and how every model did on the last test |
| Analyse logs | A model learns every user's habits from the first part of some logs and scores the rest exactly as the Lambda would: alerts with their reasons, per hour, per user, and for recorded data whether each attack was caught. Use a demo (test company F7, ArielCyber, BOTSv3) or upload your own CloudTrail S3 data events or S3 access logs |
| Live monitor | Replays two days minute by minute through the scoring Lambda's own `score_window`; an in-memory table stands in for DynamoDB and the page for SNS. **When an alert fires** chooses the response (suggest, ask me first, act automatically): each attacker's incident shows what was blocked, what was refused afterwards, and an **Undo plan** carried out on a simulated copy of the account (docs/RESPONSE.md) |
| Models, Reports | What each model was trained on and how it was tested; every PDF report, to open, delete, or delete at a chosen time |

Links open a tab and can start a run: `#analyse/run/universal_v3/demo:lab`, `#live/run/universal_v2/ariel/240`, `#live/run/universal_v2/lab/1000/auto`.
Safety: it listens on 127.0.0.1 only and answers only to `127.0.0.1` and `localhost`; every request that changes something needs the header
`X-Sentinel: 1`, which a page on another site cannot send; a strict content security policy; uploads up to 300 MB stay in `webapp/uploads` until you remove
them (Reports tab). Nothing contacts AWS. This runs the models, it does not protect an account: for that, the Lambdas must be deployed to AWS.

**Public demo site** (GitHub Pages, https://anik-10.github.io/s3-sentinel/, the `gh-pages` branch):
`python scripts/build_pages.py ../s3-sentinel-pages --url https://anik-10.github.io/s3-sentinel/ --forbid FILE` builds the console's own page with
the laboratory and BOTSv3 demos worked out in advance (each live replay recorded minute by minute), and `pages/pages.js` answers the page's requests
from those files; commit that folder and push it as `gh-pages`. Uploads, reports and "Ask me first" need a server and are left out. The build refuses
any AWS account number that is not in the demo data, and every string in `FILE` (your account ID, bucket names: keep that file out of git).
ArielCyber is left out: its repository has no licence.

Reports tab: **Delete** moves a PDF to the Windows Recycle Bin (restore it from there; on Linux or macOS, which the console also runs
on with `./start_console.sh`, it goes into `webapp/deleted_reports/`, not in git). **Schedule delete** picks a date and time on the device you are
using; the plan is kept in `webapp/scheduled_deletes.json` (not in git), the console checks every 30 seconds, and a time that passes while the
console is not running is carried out as soon as it starts. Only reports the tab lists can be deleted, and anyone who can open the console
(including through a Wi-Fi or internet link with the key) can delete them. The report scripts in `reports_universal/scripts` can write them again.

### Other devices: a phone or another laptop on the same Wi-Fi
`127.0.0.1` always means "this same device", so that link cannot work anywhere else. Double-click `start_console_lan.bat` (or run
`.venv\Scripts\python webapp\server.py --lan`). The window prints a second link like `http://192.168.x.x:8765/?key=...`, and the Overview tab on
this computer shows it too. Open that link on the other device. The device remembers the key for 30 days; without it the page says "Key needed".
* The first time, Windows Defender Firewall asks whether Python may accept connections: allow it on **Private** networks. If Windows has your
  Wi-Fi marked *Public*, first change it to Private (Settings > Network & internet > Wi-Fi > your network > Network profile type), but only if it
  is your own network. If you pressed Cancel before: Control Panel > Windows Defender Firewall > Allow an app through firewall > Python.
* Both devices must be on the same Wi-Fi. Guest networks, hotspots and some college or office networks stop devices from reaching each other.
* The router can give the computer a new address; the window always prints the current link.
* Plain HTTP on your own network: anyone on the same Wi-Fi who has the link can use the console while it runs. Delete `webapp/.lan_key` to make
  a new key, which locks out old links.

### From anywhere: the internet (phone on mobile data, a friend's laptop)
Double-click `start_console_internet.bat` (or run `.venv\Scripts\python webapp\server.py --lan --internet`). It starts **cloudflared**, Cloudflare's
tunnel program: it connects *out* to Cloudflare and gets a random `https://....trycloudflare.com` address that leads to the console. No router
settings, no firewall rule, no account. After a few seconds the window prints `from anywhere (internet): https://....trycloudflare.com/?key=...`,
and the Overview tab on this computer shows it too.
* cloudflared goes in `tools\cloudflared.exe` (not in git). Get it from https://github.com/cloudflare/cloudflared/releases (the file
  `cloudflared-windows-amd64.exe`, renamed) and compare its SHA-256 with the one on the release page, or run `winget install --id Cloudflare.cloudflared`.
* The address is new every time the console starts, and works only while this computer is on, awake and running the console window.
* The key is the login: without it every page, file and API call says "Key needed". The link is HTTPS, and its cookie is marked Secure.
  Share it only with people you trust; delete `webapp/.lan_key` to lock out every old link.
* Pages and uploads seen through the link pass through Cloudflare's servers. Cloudflare's free tunnel refuses uploads over 100 MB per file,
  so the page stops bigger files before sending them. This is Cloudflare's "quick tunnel", meant for testing: no uptime guarantee. A fixed address
  needs a free Cloudflare account and a domain (a named tunnel), which is not set up here.
* How it stays safe: cloudflared reaches the console from 127.0.0.1 like a local browser would, so the console counts a request as "this computer"
  only when it comes from 127.0.0.1, uses a local host name and carries no proxy headers. Tunnel requests carry the tunnel's host name and
  Cloudflare's headers, so they always need the key (tested). Only the address of the tunnel that this console started is accepted.

### Friends anywhere: Tailscale (free; this laptop is the hub)
Friends reach the console and download the datasets through a private Tailscale network, and train on their own computers
(CONTRIBUTING.md). Nothing is opened to the internet, and nothing costs money. Once:
1. Install Tailscale (`winget install --id Tailscale.Tailscale`) and log in (the icon near the clock, **Log in**).
2. In the Tailscale admin console, **Access controls**: replace the policy with the one below. Without it, a friend you share this
   laptop with can reach *every* port on it; with it, only the console's port.
   ```
   {
     "grants": [
       // you and your own devices: everything
       {"src": ["autogroup:member"], "dst": ["*"], "ip": ["*"]},
       // friends you share a machine with: only the S3 Sentinel console
       {"src": ["autogroup:shared"], "dst": ["*"], "ip": ["8765"]}
     ]
   }
   ```
3. **Machines**, this laptop's "..." menu, **Share**: invite each friend by email. They install Tailscale, log in with any account and accept.
4. `.venv\Scripts\python scripts\pack_datasets.py` packs `raw/` (without `_dl`) into `webapp/shared/s3sentinel-datasets.tgz` (about 18 MB,
   not in git); run it again after adding a dataset. The Overview tab then offers **Download the datasets**, with its SHA-256.
Each time: double-click `start_console_tailscale.bat`. It prints the link with the key (`http://100.x.y.z:8765/?key=...`, and the same by
Tailscale name) and opens it here; send it to your friends privately. It listens only on the Tailscale address, so the Wi-Fi and the internet
cannot reach it, and the key is still needed. It works while this laptop is on and awake: for long sessions, set Settings > System > Power >
"When plugged in, put my device to sleep after" to Never. To lock someone out: revoke their share in Tailscale and delete `webapp/.lan_key`.

## Steps
1. **Existing Behaviour Detector Lambda** - add (per S3 data event):
   `ev = normalize_event(record); apply_event(table, ev)`  (copy `sentinel_core/` into that Lambda).
   Table needs PK `principal` (S), SK `window_start` (N) and GSI `by_window` (PK `win` S, SK `principal` S); enable TTL on `expires_at`:
   `aws dynamodb update-table --table-name T --attribute-definitions AttributeName=win,AttributeType=S AttributeName=principal,AttributeType=S --global-secondary-index-updates '[{"Create":{"IndexName":"by_window","KeySchema":[{"AttributeName":"win","KeyType":"HASH"},{"AttributeName":"principal","KeyType":"RANGE"}],"Projection":{"ProjectionType":"ALL"}}}]'`
   (provisioned-capacity tables also need ProvisionedThroughput). If your schema differs, adapt `lambda_fn/store.py:DynamoStore` only.
2. **Train** (laptop, Python 3.11+): `pip install -r requirements-train.txt` then
   `python training/train_offline.py --logs my_normal_logs/ --out artifacts/v1 --version v1`
   Use weeks of the account's own normal CloudTrail S3 data events. Add `--trim 0.01` if the logs might contain an attack.
   It prints `EXPECTED_MANIFEST_SHA256=...` - keep it.
3. **Upload** `manifest.json` and `model.npz` to `s3://<ModelBucket>/models/v1/`.
4. **Build + deploy**: `./scripts/build_lambda.sh` then `sam deploy --guided` (parameters in `infra/template.yaml`;
   set `ExpectedManifestSha256` to the value from step 2, and `TrainerPrincipalArn` to your trainer role).
5. **Verify**: invoke once (`aws lambda invoke ... --payload '{}'`), check CloudWatch logs for `model_loaded` and `scored`.
6. **Response** (optional): the same deploy adds the Response Lambda in `suggest` mode, which changes nothing and e-mails the actions.
   Switch to `approve` or `auto` (parameter `ResponseMode`) only after reading docs/RESPONSE.md.

## How decisions are made
* ML: alert when score >= threshold for the chosen **alert budget** (`BUDGET_PCT`, % of normal windows allowed to alert; thresholds are stored in the manifest;
  `model`, the default, uses the budget the model recommends).
* Rules: counter above max(floor, largest value seen in this account's normal data); anonymous access if never seen; SSE-C writes.
* Risk: ML+rule or 3 sustained ML windows = **high**; ML alone or a critical rule (SSE-C, anonymous) = **medium**; rule alone = low (left to your existing rule Lambda unless `INCLUDE_RULE_ONLY=1`).
* 10-minute cooldown: one notification per incident unless the risk rises.

## v2: two-stage model, attack simulator, multi-dataset benchmark
* **Stage 1** (unchanged): Isolation Forest on benign windows. Same feature contract, so v1 artifacts keep working.
* **Stage 2** (new, optional): supervised *attack likelihood* (`--stage2 forest|logistic|none`, default forest) on the model's features + the stage-1 score, scored in numpy inside the Lambda (no scikit-learn). It is now trained on relocated behaviours (next section); this section describes the original recipe, still used by `benchmark.py`: **simulated** attacks (`training/simulator.py`: 12 scenarios incl. SSE-C overwrite, in-place KMS re-encrypt, mass delete, exfil, recon, anonymous access, and hard 'low and slow' / 'inside normal volume' cases) added to your real benign windows. Alerts when either stage fires; both agreeing = high risk. Its threshold comes from out-of-fold benign scores (`S2_BUDGET_PCT`, default = `BUDGET_PCT`).
* **Benchmark**: `python training/benchmark.py --config configs/datasets.json --out reports` (or `--demo`) trains and compares iforest, LOF, one-class SVM, a z-score baseline, rules, stage 2 (two kinds), gradient boosting (research only) and the full Risk Decision on every dataset in the config, with a time/blocks hold-out, per-scenario recall, **leave-one-scenario-out**, and real-label scores when the dataset has them. Add a dataset = add a block to the JSON; add a model = add a class to `unsupervised_zoo()`.
* Example output: `reports/example_ariel_benchmark.md`. **Read its caveats before quoting any number.**

## Contract 1.4: where-memory, training on every dataset, and the universal model v3 (2 December 2026)
**Recommended model: still v2** (`artifacts/universal`). v3 met both targets on its test but did not meet the rule written beforehand for replacing v2.
All of it needs **both** Lambdas redeployed: the detector now also writes a set `places` (hashed bucket and folder) and a counter `qs_count` (requests made
through presigned links, CloudTrail `AuthenticationMethod = QueryString`); the scoring Lambda keeps the hashed buckets. Models trained before 1.4 load and
score exactly as before (identical F6 result, identical training rows).

* **Where-memory** (`sentinel_core/where.py`): a folder is the first one or two parts of a key, digits and long IDs folded together (`raw/2026-11-03/x` and
  `raw/2026-11-04/y` are one folder). Learned per principal: the folders and buckets it used; a principal's memory counts in proportion to its history,
  so a new identity is never "everything is new". v3 uses personal memory only; `artifacts/universal_v3_account` also remembers what the whole account uses.
* **Training on every dataset** (`training/realdata.py`): every local source becomes training material; v3 is trained on 651 virtual accounts and all
  15 real and laboratory accounts, real data carrying 35% of the weight (chosen by leaving each source out: `reports_universal/S3_Sentinel_All_Data_Report.pdf`).
  On the real accounts this changes no alert; the gain is on the three laboratories, which share their author.
* **Laboratory F7** (`training/redteam_lab_f7.py`), written and recorded after v3 was frozen: one company with stable bucket and folder names, 16 everyday
  users (presigned downloads, a payroll run, new project folders, a new hire, a one-off migration), 17 attack types, half of the users' attack replays inside
  the victim's own folders.

| F7, identical data, 10 seeds | attack runs caught within 5 min | by an intruder | false alarms (normal windows) | mean of users | new hire |
|---|---|---|---|---|---|
| **universal v3** | **80.9%** (seeds 77.2 to 83.1) | 69.7% | 6 of 3,570 | 0.42% | 0 of 187 |
| universal v2 (recommended) | 74.2% | 65.2% | 1 of 3,570 | 0.06% | 0 of 187 |
| v3 with account memory (for information) | 84.6% | 85.2% | 2 of 3,570 | 0.15% | 0 of 187 |
| old recipe, trained on the same period | 93.0% | 89.5% | 55 of 3,570 (1.6%) | 8.4% | 118 of 187 |
| rules alone | 29.4% | 30.1% | 0 | 0% | 0 of 187 |

**Read this before quoting it** (everything is logged in `docs/EVALUATION_PROTOCOL.md`, `reports_universal/S3_Sentinel_Version_3_Report.pdf`).
* The rule for replacing v2 required more attacks caught **and** no more false alarms. v3 had 6 against 1 (all one analyst reading other teams' folders), so v2
  stays recommended, although v2 missed the 80% target on F7.
* The choice rule picked account memory by 0.002 points while it flagged 78% of a stranger's normal windows in development; I deviated to personal
  memory before training the final models. F7 did not support the deviation: account memory did better there, because F7's new hire used shared data.
* Gains are on the quiet thefts by a known user's credentials (one folder 38% to 45%, bursts 32% to 43%, presigned links 38% to 56%). A stranger's quiet theft is
  still missed by v3 (0 to 19%); account memory catches about half of them.
* Same author for model and laboratory; small numbers. On the new public flAWS2 logs both versions miss the two single listing calls made with stolen keys.
* Your own logs decide between them: `python scripts/collect_aws.py train` fits v2, v3 and v3 with account memory to your account (plus one model from
  scratch) and writes a report for each; deploy only one whose report says deployable.

```sh
python training/personal.py --logs raw_aws/ --name my_account_v3 --base artifacts/universal_v3       # one model, your logs, a report
python training/realdata.py study --cache SCRATCH --out reports_universal/alldata_study.json          # the leave-one-source-out study
python training/lab_eval.py --lab raw/redteam_lab_f7 --where --cycle --models v3=artifacts/universal_v3,v2=artifacts/universal_v2 --out f7.json
```

## Contract 1.3: risky changes, the last hour, and the universal model v2 (1 December 2026)
Three additions. All of it needs **both** Lambdas redeployed (new counters `head_count`, `rekey_count`, `bytes_out`, `bytes_in` and a
string set `flags` in DynamoDB). Models trained before 1.3 load and score exactly as before (largest difference 0.0).

* **Risky changes** (`sentinel_core/control_plane.py`): 22 kinds, such as a public bucket, a policy for another account, versioning or
  logging switched off, deletion by lifecycle rule, re-encryption with a foreign key. 15 alert on their own, unless that user
  does it habitually (3 or more days of the learning period). They work with every model.
* **One hour of history** per user (older models: 15 minutes), so slow attacks add up.
* **Universal model** (`training/universal.py`): trained on 675 virtual accounts (`training/worlds.py`), then fitted to one account, which teaches it that
  account's habits. `artifacts/universal` is **v2**; v1 is in `artifacts/universal_v1` and must not be used (209 false alarms on `ariel_test`).

```sh
python training/personal.py --logs raw_aws/ --name my_account      # fit, test on your later data, decide if deployable
```

### How v2 was chosen and tested
18 settings, choice rule written down first, development data only. Then frozen, and tested **once** on a new lab (F6) written and recorded
afterwards: 16 attack types and 12 everyday users, run with the AWS CLI, boto3, s3cmd, s3fs and presigned links against a local server; 10 seeds;
learning and test recordings disjoint. Everything is logged in `docs/EVALUATION_PROTOCOL.md`, including what went wrong.

| F6, identical data | attack runs caught within 5 min | by an intruder | false alarms (normal windows) | mean of users |
|---|---|---|---|---|
| **universal v2** | **81.7%** (seeds 79.3 to 84.4) | 74.3% | **0 of 2,436** | 0% |
| universal v1 | 82.3% | 74.5% | 3 of 2,436 | 0.03% |
| old recipe, trained on the same period | 95.5% | 91.4% | 50 of 2,436 (2.1%) | 10.1% |
| rules alone | 25.0% | 25.1% | 0 | 0% |

Targets fixed beforehand: at least 80% of attack runs, at most 1% of normal windows (pooled and mean of users). v2 meets both. The old recipe
misses the second. At about equal false alarms (4 to 7 of 2,436) v2 catches 91 to 95%, the old recipe 79% (exploratory, after the test).

**Read this before quoting it.**
* A laboratory, written by the author of the model. No real traffic of real people has been scored.
* The 2,436 windows are ten draws from 220 everyday recordings (**292 distinct windows**). Zero alarms in 292 only shows that the true rate is probably below
  about 1% (95% bound 1.0% by window, 1.4% by recording): the 1% target is met, not proven. The attack rate rests on 64 recordings.
* The one-off migration job was excluded beforehand and reported separately: it was flagged every time (6 of 6). Counting it, the mean of users is 5.3% and
  v2 misses the second target.
* F6 does **not** show that v2 is better than v1. v2's gain is on real but already used data: `ariel_test` 27 false alarms instead of 209 (36 of 40 attacks),
  SANS 0 instead of 765 of 3,089 without the log-delivery exemption, BOTSv3 0 instead of 5 of 102.
* Log delivery is never scored, so the fair denominator for `ariel_test` is 487, not 772: 5.5%, of which 26 of 27 are user1 (see above). Without user1: 1 of 459.
* **A legitimate user it has never learned is flagged 11% of the time** (75 of 684; mean of users 34%; v1 22%, old recipe 75%). Expect alerts whenever a new
  application or person starts, until the model has been fitted again.
* **Weak:** theft of one folder of 40 to 90 objects (42% caught), in patient bursts (38%), through presigned links (54%). An intruder without
  any history doing these three is **never** caught (0 of 127).
* The alert budget is 0.25%. F6 suggests that 1% would catch 88% with no more false alarms, but a setting may not be chosen on the test that suggested it.
* Identity check: learned users 79%, strangers 89.5%; passes (limit 15 points), with the two log services at 58%.

## Trained on behaviour, not on time or identity (contract 1.2)
Models are trained on **what was done, relative to that user's own habits** (`C.BEHAVIOUR`, 28 features). None of them can
see a raw volume, a date, an hour, a user name or a user type. All come from fields the Behaviour Detector Lambda already
writes, so there is no DynamoDB change; the **scoring Lambda must be redeployed** (contract 1.2).

| group | what it measures |
|---|---|
| `z_*` (8) | how far above this user's own normal: requests, reads, writes, deletes, listing, inspection, objects, buckets |
| `nov_*` (7) | an operation this user rarely performs |
| `mix_shift`, `mix_shift_vol` | a different mix of operations than usual |
| `seq_*` (4), `pressure_t15` | order inside 15 minutes: read then delete, look then act, configuration change then writes; sustained pressure |
| ratios (6) | share of reads, writes, deletes, inspection, denied, SSE-C |

How they are trained (`training/behaviours.py`):
* **Attacks differ from normal only in behaviour.** Twelve behaviours (bulk and slow reading, writing, deleting, read-then-delete,
  probing, tampering, ...) are carried out by identities from the normal data, at moments they are normally active, on top of
  their own work. A quarter are done by a new identity.
* **Identity dropout.** Every normal window is also shown as if done by someone with no history. Being new is not an attack.
* **No fallback by user type.** A user without history is judged by everyone's habits. With few users, "the habits of IAM users"
  are one person's habits.

### Why: two shortcuts found in earlier models
| same measurement for each saved model, held-out ArielCyber data | time features (v1.1) | volume + identity | behaviour |
|---|---|---|---|
| recall when only the date or hour is moved | 45% to 93% | 90% (same on every date) | 88% (same on every date) |
| recall, attacks done by the user who did them | 90% | 87% | 84% |
| recall, same attacks done by the 4 users the model has learned | **49%** | **34%** | **89%** |
| recall, same attacks done by 3 active users it has not learned | 54% | 79% | 90% |
| recall, same attacks done by a new user | 63% | 87% | 84% |
| stage 2 catches attacks that stage 1 misses | 0 | 0 | 9 of 35 |
| mean caught over 10 seeds (range) | - | 30.3 / 40 (26-35) | 31.1 / 40 (24-36) |
| mean false alarms over 10 seeds (range) | - | 26.1 / 772 (25-27) | 25.8 / 772 (24-27) |

**Read this before quoting it.**
* **The identity check was corrected on 30 November 2026.** It treated users *active in the scored data* as users the model knows. The test
  data comes from another AWS account, so three of those four were strangers. The old check could pass a model that catches no attack
  by the only user it has learned (regression test in `tests/test_behaviour.py`). No model changed; `honeybucket` went from "pass" to
  "not tested". Earlier figures for "users the model knows" (37% to 87%, 63% to 89%) are withdrawn. On development data the gain is
  72% to 89%: the most cautious figure, although that data was also used to choose the recipe.
* Habits of real people are untested: the learned identities are two AWS services and two application roles.
* The headline recall did not improve (30.3 to 31.1 is noise). What improved is that it no longer depends on when or by whom.
* The held-out attacks were scored twice: the first version (30.1 of 40, 16-72 false alarms) was unstable and failed a stricter
  identity check. The fix was chosen on development data only, but the second score is not a first look.
* All 40 attack windows are one hour of one attack script run by one user, on one day. Treat it as about one incident.
* 25 of the 27 false alarms are that same user, all within 5 minutes of a labelled attack: bulk uploads, mass deletions and
  bucket creation that look like the script's own unlabelled set-up and clean-up. Elsewhere there are 2 in 744 windows. That is our
  reading of the labels, not a fact in the dataset.
* `ariel_combined` (extra real attacks in stage 2) is worse and **fails** the identity check.
* Attacks that are a handful of calls (bucket policy, versioning, lifecycle, KMS copy) are missed by these models alone: 0 of 21 windows. With the risky-change
  rules of contract 1.3 the same models catch 8 of 21, with `ariel_test` unchanged (35 of 40, 27 of 772).
* On later data from the same account the false-alarm rate is 5.5% against a 1% budget: 5 days of history are not enough.

### Checks on every model (`training/pipeline.py`)
* **Clock check:** the same activity with only the date or hour moved (+1 to +6 days; +6, +12, +18 h), and synthetic attacks moved to
  usual times (both stages, and stage 1 alone). A change above 10 points fails.
* **Identity check:** the same attacks carried out by every user the model has **learned** (own baseline in the artifact, whether or not
  they are active in the scored data), by a new user and as recorded must be caught equally often (within 15 points), and normal
  activity by a new user must not be flagged. Active users it has not learned are reported but never averaged in. If no user could be
  learned the result is "not tested", which is not a pass. Works without labelled attacks.
* Mean and range over 10 seeds; no confidence interval when attacks come from fewer than 5 days; all 7 weekdays required.

A failed check means `deployable: false` in the manifest. `train_offline.py` does not run these checks. The old recipes remain for
comparison (`--features volume|all`). Do not deploy or quote `reports_v11/`, `artifacts/v2`, `artifacts/flaws` or
`artifacts/trained_old_*`.

The v1.1 claims that time features improved detection are **withdrawn**: 1,443 of the 1,451 simulated attack windows in that
benchmark fell on days with no normal activity.

**Artifacts declare their own feature list and the loader honours it.** `load_artifact` accepts any manifest whose `features`
are a subset of what this build can compute and whose contract *major* version matches, then scores it on exactly the vector
it was trained on (`Artifact.feats`). A model that needs features this build cannot compute is refused, never scored on a
silently wrong vector.

## Tests (run: `python -m pytest tests`; needs `pip install -r requirements-dev.txt`)
* numpy forest == scikit-learn to 1e-9; hand-checked feature values; tampered model/manifest/pin refused.
* **Training-serving skew:** events written through `apply_event` into (emulated) DynamoDB give counters identical to the training windows (also when events arrive shuffled).
* v2: simulator is deterministic and never mutates its input; stage-2 numpy scoring == scikit-learn (both kinds); v1 artifacts still load; the benchmark's vectorised scorer makes the same decisions as the Lambda's `score_window`.
* Handler end to end on emulated S3 + DynamoDB + SNS/SQS: alerts published once, re-run is idempotent, wrong hash refuses to load.
* v1.1: new features hand-checked (scan 1.0 vs re-read 0.01 on `key_diversity`, off-hours/weekend flags, hour rarity);
  a contract-1.0 artifact still loads and is scored on **36** features while the contract can build **47**;
  an artifact naming an unknown feature, or a different contract major version, is refused.
* Pipeline: every supported log format, duplicates, hostile input, the data audit, and the clock check (a model that only
  knows the weekday or odd hours must fail it; the default features must give identical results on every date).
* Behaviour: hand-checked features, identical vectors whatever the date, hour, user or user type; the identity check must fail a
  model that only knows the user, in either direction; artifacts trained before contract 1.2 score exactly as before.
* `scripts/collect_aws.py` on emulated AWS: existing trails untouched, log bucket private, nothing changes without `--yes`.
* Contract 1.3: every risky change and its harmless twin, boosted trees == scikit-learn, personalising can never switch the detector off.
* Lab evaluation: learning and test recordings never overlap, every arm sees the same data. `personal.py`: one failed check forbids deployment,
  log delivery cannot dilute the false-alarm rate, labelled attacks are never learned.
* Local console: listens on 127.0.0.1 only, refuses other host names and requests without its header, no path tricks, uploads checked,
  a demo finds the opened bucket, the live replay gives the batch scores. Wi-Fi mode: pages, files, reports and the API all refuse a device
  without the key, a wrong or empty key is refused, the right link sets an HttpOnly cookie and drops the key from the address bar. Internet mode
  (a stand-in prints what cloudflared prints): visitors arriving through the tunnel from 127.0.0.1 still need the key, so does the tunnel's name
  without Cloudflare's headers and a local name with a proxy header; other tunnels are refused; the cookie is Secure; uploads over 100 MB are refused. Reports: only listed PDFs can be deleted (no path tricks), only from the console's own page; a delete clears
  its schedule; times in the past or over 5 years ahead are refused; a due delete that fails stays scheduled and is retried; a report removed
  by hand just leaves the schedule; the tests never touch the real Recycle Bin; on Linux a deleted report lands in `webapp/deleted_reports/` and
  a second report of the same name never overwrites the first. Tailscale mode finds the server's Tailscale address, says plainly when Tailscale
  is missing, and refuses `--internet`; it answers at its Tailscale name and any Tailscale address (a shared machine can get another one in a
  friend's network) but not at look-alike names, other ports or other networks; on Linux the key file is readable by its owner only. The datasets
  download needs the key, leaves out the original downloads, and serves nothing but its one file. A refused request is answered after its
  body is read, so the browser shows the reason instead of a reset connection (this made one test fail now and then on Windows). Only the 4 tests that analyse the BOTSv3 demo
  need the datasets; the rest also run on GitHub, where `raw/` does not exist.
* Contract 1.4: folders fold dates and IDs together; presigned requests counted from CloudTrail and access logs; places written within the key cap;
  older models score identically; the where-features never call a stranger new; laboratory attacks land in the victim's own folders; v3 scores the same
  through the Lambda's own store as in training.
* Response (docs/RESPONSE.md, `tests/test_response.py`): the right block per identity, guardrails, every action undone exactly on emulated
  AWS, the undo plan putting files back on emulated S3 and in the simulated account alike, every laboratory attack undone or reported lost,
  the Response Lambda's audit trail, hourly limit and single-use approval links, the template valid.
* Demo site (`tests/test_pages.py`): `pages/pages.js` plays a recording back exactly as the console showed it, mid-way and at the end, and pauses,
  resumes and stops; the site runs the console's own `app.js`; the build refuses a forbidden string or a foreign AWS account and then writes nothing.
* Colab notebook: the datasets file is unpacked only into `raw/` (an absolute path, `..` or a link refuses the whole file before anything
  is written) and only when its SHA-256 matches; every job runs files that exist; a run keeps its full log and records commit, package
  versions and time; the notebook is committed without outputs or tokens, its cells are plain Python, and its job list matches the helper.

## Measured
* Lambda package: **58 MB** (numpy). scikit-learn+pandas would be **260 MB** (> 250 MB limit) - hence numpy-only scoring.
* Replay of the public labelled dataset's held-out period through this exact path (trained on its other normal logs; `scripts/replay_dataset.py`):
  ML at 1% budget recall 0.85 / precision 0.57 / false-positive rate 3.4%; Risk Decision recall 0.90 / precision 0.58;
  62 flagged windows became **10 notifications** thanks to the cooldown. This is one seed (42): over 10 seeds stage 1 catches
  26-36 of the 40 attack windows (mean 31.1), all from one account on one day. Do not quote 0.90.

## What the v2 benchmark does and does not show (ArielCyber data, details in reports/)
* On **simulated** held-out attacks the two-stage model finds clearly more than stage 1 alone (episode recall 0.96 vs 0.63; window recall 0.75 vs 0.40; stage 1 misses most in-place re-encryption, mass deletes and stealthy slow deletes). A plain z-score baseline (`maxz`) also scores well there (0.99 episode recall, similar false-alarm rate) because simulated attacks are volume anomalies by construction - do not read this as proof against real attackers.
* On the dataset's **real** attack windows (40) stage 2 adds **nothing**: the Risk Decision is identical to stage 1 (recall 0.90, precision 0.58, FPR 3.4%). Simulated attacks do not resemble that dataset's real ones.
* Attacks that stay inside normal volume (`sub_baseline_*`) are mostly missed (leave-one-scenario-out recall 0.0-0.6). That is the honest floor of a volume/behaviour detector.
* Realised false-alarm rate on held-out data was 2-4% against a 1% budget: the ArielCyber data is small (662 windows) and stitched from different periods. With your own account's history, re-measure.

## Not verified (be honest with yourself before relying on it)
* Nothing was deployed to a real AWS account; AWS behaviour is emulated (moto). Run step 5 in a test account first.
* **CloudTrail -> EventBridge delivery delay is unmeasured.** `SettleSeconds` (default 120) must exceed it or windows are scored before all events arrive. Measure it.
* Your DynamoDB schema is assumed (see step 1). `overwrite_ratio` was dropped from the model because it needs object-existence state the diagram does not show.
* `first_ts/last_ts` are set in arrival order; with badly shuffled events the burst-rate feature drifts (worst case seen: 33 s). Counters are exact regardless.
* Isolation Forest cannot extrapolate beyond training data (a 300-write burst from a role that normally writes ~3 scored *below* the alert line in a test) - that is why rules stay on and SSE-C/anonymous are critical rules.
* The example artifact in `artifacts/example_v1_NOT_FOR_PRODUCTION/` was trained on a public lab dataset only to exercise the deployment path (version `replay`, pin `575e317b93f365117e7f6dfb5ef484065d697a15ba0b88515797b6c4db07646b`).
