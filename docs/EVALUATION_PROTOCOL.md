# Evaluation protocol for contract 1.3 (written 2026-12-01, before any 1.3 model existed)

The earlier test set (`ariel_test`) has been scored several times, so no new claim may rest on it. These rules were fixed
before the first 1.3 model was trained. Anything that deviates from them is reported as a deviation.

## Development data: may be looked at, tuned on and selected on
* `ariel` (training account: 662 normal windows, 16 attack windows)
* `flaws`, `honeybucket`, all Splunk sets, `ec2_proxy_exfil`
* virtual accounts from `training/worlds.py` (generated; a different set of personas is held out inside development)

## Already used: reported for continuity only, never selected on
* `ariel_test` (40 attack windows, about one incident)

## Final tests: scored ONCE, after the model, thresholds and code are frozen
| id | data | what it measures |
|---|---|---|
| F1 | **Panther** rule test events (16 S3 rules, positive and negative, written by other people) | risky-change detector: hits and false hits |
| F2 | **Invictus / Stratus Red Team** (real AWS account, 271 S3 events) | real control-plane attacks: log-lifecycle tampering, bucket-policy backdoor. Terraform set-up and clean-up is normal |
| F3 | **BOTSv3** (simulated company, 912 CloudTrail S3 events, 1,278 access-log lines, one day) | bucket made public; false alarms on normal staff and tooling |
| F4 | **SANS 504 lab** (real AWS account, 4 days, log-delivery services and the owner) | false alarms on an account the model has never seen |
| F5 | **Red-team lab**: real tools (AWS CLI, boto3 scripts) run against a local S3 server, placed on normal traffic | object-level attacks by real tools, not by our generator |

Facts about F4 established from the raw events, before any model saw them: the attacker (`jmerckle`) acted on 2021-07-29
13:02-14:01, ten hours BEFORE S3 data events were switched on (23:53), so no object-level attack is visible. The 1,168
`GetObject` calls on 2021-07-30 16:32 are the account owner's own `aws s3 sync` of the CloudTrail logs. They are a legitimate
bulk download and are reported separately: an alert there is neither counted as a catch nor as a false alarm.

## Rules
1. Selection uses development data only. The number of candidates tried is reported.
2. Every final test is run by one script, once. Re-runs only for a bug in the script, and then say so.
3. Habits are learned from the account's own earlier, attack-free activity; what is scored always lies after it.
4. Report windows AND incidents; mean and range over 10 seeds; no confidence interval for fewer than 5 attack days.
5. The clock check and the identity check must pass.
6. Targets set in advance: at most 1% of normal windows flagged on F4; every F2 attack step flagged; at least 80% of F5
   attack runs detected within 5 minutes while at most 1% of the lab's normal windows are flagged. Missing a target is
   reported as missing it.

## Log (kept so that nothing can be quietly rewritten)
* 2026-12-01 10:56 Model v1 frozen (`reports_universal/FROZEN.txt`). Amendment made BEFORE any final test: windows in which an AWS
  log-delivery service only writes are not scored. Consequence, seen afterwards: every F4 window is exempt, so F4 says nothing
  about the model. Without the exemption v1 would have flagged 765 of 3,089 of them.
* 2026-12-01 11:2x F1-F5 scored once for v1. Results: `reports_universal/v1_final_F1_F2_F3_F4_F5.json`. Script bug found in F2: Terraform's
  set-up calls also carry the tool's user agent and were labelled as attack steps; the two real steps (PutBucketLifecycle,
  PutBucketPolicy with an outside account) were both caught. In F1, three of the four false hits are other risky events used
  as negative examples for a different rule; one is real ("Logging Field Missing").
* v1 also flagged 208 of 772 normal `ariel_test` windows, nearly all by two application roles that account had and the training
  account did not. The development rig had never tested applications without a history. F1-F5 and `ariel_test` are therefore
  spent: they are development data from here on, for v2.
* v2 is tested on F6: a second red-team lab with different attack and everyday scenarios, written after v2 was designed and recorded
  after v2 was frozen. Targets: at least 80% of attack runs within 5 minutes, at most 1% of normal windows.
* 2026-12-01 11:3x ERROR found in F5 after scoring: the lab has six recorded runs per everyday user, and the learning period and the test
  period both replay the same runs (every test-period run had also been replayed while learning). "0 of 851 normal windows flagged" is
  therefore INVALID, and 784 of those 851 windows are one user. The 138 of 168 attack runs were not in the learning period, but the
  same replays make the everyday habits too regular, so 82% is optimistic; the scenarios were also written by the model's author, and
  only one seed was run instead of ten. F5's false-alarm target is NOT met: it was not validly measured.
* 2026-12-01 11:4x v1 source rebuilt by undoing the v2 patch; all 16 frozen source files match `FROZEN.txt`. `ariel_test` and the small attack
  sets reproduce exactly (`reports_universal/v1_reproduced_old_vs_new.json`). CORRECTION: the gain on the small sets (1 to 9 of 22 windows) comes
  from the risky-change rules, not from the universal model. `artifacts/trained/ariel` scored with the same code also catches 9 of 22,
  with `ariel_test` unchanged (35 of 40, 27 of 772 false alarms).

## v2: how the setting is chosen, and how F6 is run (written 2026-12-01 12:12, before any candidate below was scored for this choice)
* Candidates: population yardstick q in {0.5, 0.7, 0.85} x small-history allowance in {0, 2} (a principal's own limits are raised by
  allowance / sqrt(windows learned), in log units) x stage-2 alert budget in {1.0, 0.5, 0.25} %. 18 settings, nothing else is varied.
  q = 0.5 and 0.7 without allowance had been seen before (`uni14`); the others had not.
* All data used here is development data, including F1-F5 and `ariel_test`, which are spent.
* False-alarm score: mean of eight rates. (1) `ariel` later blocks, (2) the same as done by new identities, (3) `ariel` application roles with
  no history, (4) the same after 40 learned windows, (5) `ariel_test` without user1, (6) BOTSv3 named users, (7) development lab, mean
  of per-user rates, (8) virtual accounts. user1 is the attacker of `ariel_test`; its 28 normal windows lie between its own attacks and
  are reported separately.
* Detection score: mean of seven rates. (1) `ariel` attacks by learned users, (2) by a new identity, (3) `ariel_test`, (4) virtual accounts,
  (5) development lab runs by learned users, (6) by an intruder, (7) the eight small attack sets.
* Choice: the highest detection score among settings with a false-alarm score of at most 1%. If there is none, the lowest false-alarm
  score among settings with a detection score of at least 60%.
* The development lab (`raw/redteam_lab_dev`) uses the old scenarios with 20 recordings per everyday user. Recordings used for learning and
  for testing are disjoint (asserted in code).
* F6: scenarios written only after v2 is frozen; recorded after that; scored once by `training/lab_eval.py` with 10 seeds. Every seed splits the
  recordings into disjoint learning and test sets. Three arms on identical data: v2 personalised; the old per-account recipe (as `ariel`)
  trained on the same learning period; risky-change and volume rules alone. Targets as before: at least 80% of attack runs
  within 5 minutes, at most 1% of normal windows. Both the pooled rate and the mean of per-user rates must meet the 1%, because one busy
  user can hide the others.
* v2 replaces `ariel` + rules as the recommended model only if it meets both targets on F6 and is better than the old recipe there.
  Otherwise the old recipe stays recommended, and that is what is reported.

### Log of v2
* 2026-12-01, development lab recorded (182 recordings), all 18 settings scored (`reports_universal/v2_selection_all_18.json`). The rule selects
  q = 0.7, allowance 2, budget 0.25 % (false-alarm score 0.54 %, detection score 81.1 %). Four settings met the 1 % limit. q = 0.7,
  allowance 2, budget 0.5 % had a higher detection score (82.2 %) and missed the limit by 0.01 points (1.01 %): excluded by the rule.
  These are development figures: the yardstick q was in effect tuned on the two application roles of `ariel`.
* The final model is trained with this setting on 700 accounts and 5 bags (candidates: 220 accounts, 2 bags), then frozen whatever the
  development suite says about it.
* 2026-12-01 13:4x final v2 trained (`artifacts/universal_v2`, 675 accounts, 5 bags). Development suite: false-alarm score 0.53 %, detection score 80.7 %.
  126 tests pass (one expectation that had the old alert budget written into it was corrected). Frozen: `reports_universal/FROZEN_v2.txt`; source
  in `reports_universal/frozen_v2_source.zip`. No F6 scenario had been written at this moment.
* F6 details fixed at the freeze: the harness (`training/lab_eval.py`) is frozen with the model. A rarely active account's one-off bulk job is
  reported separately and not counted (policy of `training/universal.py`); such users must be named in the lab's `schedule.json` before
  scoring. v1 is scored too, for comparison. The pass/fail decision uses arm "v2" only.
* 2026-12-01 13:5x (the line above should say 13:32). F6 lab written: 12 everyday users, 16 attack scenarios, 4 + 20 recordings each
  (`training/redteam_lab_f6.py`, sha256 bd0ab397...). Before recording, every scenario was run once or twice to see that the recorder captured the calls; three
  tool problems were fixed (presigned links were unsigned-v4, s3cmd crashed on a Windows library, its target folder was missing). No
  model was loaded during any of this. All 35 frozen files unchanged (this log excepted).
* 2026-12-01 14:3x F6 recorded (304 recordings, `reports_universal/F6_data_sha256.txt`) and scored ONCE, 10 seeds (`reports_universal/F6_v2.json`). v2: 0 of
  2,436 normal windows flagged (pooled and per user), 81.7 % of attack runs within 5 minutes (seeds 79.3 to 84.4 %; learned users
  84.4 %, intruder 74.3 %). BOTH TARGETS MET (the attack target on the mean; two of ten seeds, 79.3 and 79.7 %, are below 80 %).
  Old recipe on identical data: 95.5 % of attack runs, 50 of 2,436 normal windows (2.1 %; mean of users 10.1 %): misses the false-alarm
  target. Rules alone: 25 %. v1: 82.3 %, 3 of 2,436: it meets both targets too, so F6 does NOT show that v2 is better than v1.
  What v1 failed at (applications without a history) is hardly present in F6: 3 contractor windows and 6 of the migration.
  Reported separately as fixed beforehand: the migration was flagged 6 of 6 times by v1 and v2 (0 of 6 by the old recipe).
  Weak: one folder of 40-90 objects 68/160, patient bursts 60/160, presigned links 86/160; by an intruder 0/44, 0/42 and 0/41.
  Counting the migration as normal after all: v2 pooled 0.26 %, mean of users 5.3 % (v1 5.3 %, old recipe 9.6 %); with that the second target
  would be missed. The exclusion was fixed before recording, but the result depends on it, so it is stated here.
* 2026-12-01 14:4x clock and identity check of v2 pass; `ariel_test` 36 of 40 with 27 of 772 false alarms (v1: 208), small sets 10 of 22, BOTSv3 named users
  0 of 102, SANS without the exemption 0 of 3,089 (v1: 765). All development data (`reports_universal/v2_development_checks.json`); SANS
  without the exemption was not part of the choice.
* Exploratory analyses started AFTER F6 was scored; they cannot change v2: (A) F6 at other alert budgets, to compare v2 and the old recipe at
  equal false alarms; (B) every regular F6 user in turn left out of the learning period, 3 seeds: false alarms on legitimate strangers.
* 2026-12-01 exploratory results. (A) `F6_exploratory_budgets.json`. v2 at budget 0.25 / 0.5 / 1 / 2 / 5 %: 81.7 / 85.4 / 88.0 / 91.0 / 94.8 % of attack runs with
  0 / 0 / 0 / 4 / 7 of 2,436 false alarms. Old recipe at 0.1 / 0.25 / 0.5 / 1 / 2 %: 79.5 / 88.8 / 91.9 / 95.5 / 97.4 % with 5 / 12 / 21 / 50 / 95. At equal false alarms (4 to 7) v2
  catches 91 to 95 %, the old recipe 79 %. The default stays 0.25 %: a higher one may not be chosen on the test that suggested it.
  (B) `F6_exploratory_unknown_users.json`: normal windows of a legitimate user left out of the learning period that are flagged: v2 75 of 684 (mean
  of users 34 %), v1 74 of 684 (22 %), old recipe 607 of 684 (75 %). The cold-start problem is NOT solved: v2 is not better than v1 here. Its
  gains on cold applications (`ariel`, `ariel_test`) were measured on the data it was tuned on.
* Decision by the rule fixed beforehand: v2 meets both targets on F6, the old recipe misses one, and v2 is better at equal false alarms. v2 becomes the
  recommended model (`artifacts/universal`; v1 stays in `artifacts/universal_v1`). It is NOT deployable: nothing here is real traffic of real people.
* 2026-12-01 DILUTION found after F6: 1.3 models never score windows in which AWS only delivers logs, but the `ariel`, `ariel_test` and SANS figures
  counted them as normal windows. `ariel_test` has 285 of them: v2 flags 27 of 487 scored windows (5.5 %), not 27 of 772 (3.5 %); 26 are user1,
  without user1 it is 1 of 459. v1: 209 of 487 with the present rules. Old `ariel` model, which does score them: 27 of 772 stands. The `ariel`
  rates in the v2 choice (1.8 %, 2.0 %) are diluted the same way: all 8 flagged windows belong to the one human user, between that user's own
  labelled attacks (uploads at 113 per minute from 05:44, bucket deletions from 06:00 on 2026-04-28), i.e. set-up and clean-up labelled as normal.
  F6 contains no log delivery and is not affected. `training/personal.py` counts scored windows only.
* 2026-12-01 SAMPLE SIZE of F6, computed after scoring: the 2,436 normal windows are ten draws from 220 recordings with 292 distinct windows. Zero
  false alarms therefore bound the true rate at about 1.0 % (rule of three, by window) or 1.4 % (by recording). The target of 1 % is met by the
  measurement but not proven by it. The seeds vary the calendar, the split and the users; they are not independent laboratories.
* 2026-12-01 the Lambda package (`build/lambda`) is rebuilt from the 1.3 source: all five artifacts load from it and the four older ones score
  identically to the 1.2 package (largest difference 0). `training/personal.py` added after the freeze; it does not change v2.

## Training on every dataset (written 2026-12-02 11:2x, before any model below was trained)
* Question: does training the universal model on the real and laboratory data as well as on virtual accounts help on data it has not seen?
* All local data is development data (spent). Groups: `ariel` (ariel and ariel_test), `botsv3`, `sans`, `invictus`, `small` (the eight small attack
  sets and the honeypot bucket), `lab_f5`, `lab_dev`, `lab_f6`. flaws.cloud is not trained on: most of its "normal" traffic is attackers and it has no
  object-level calls.
* New public data searched for on 2026-12-02. Found: the flAWS2 logs (35 events, 22 of them S3; two calls made with stolen role credentials) and a
  third-party generator whose only S3 attack is one scripted download. flAWS2 is kept out of all training and reported as a small real check.
* Candidates: share of the training weight given to real and laboratory data, s in {0, 0.15, 0.35} (normal and attack weight separately). Everything else as
  v2 (features, q 0.7, allowance 2, budget 0.25 %); 300 virtual training accounts, 80 calibration accounts (virtual only), 3 bags.
* Leave one group out: for every group, the model trained without that group is scored on it. s = 0 is one model, scored on every group.
* False-alarm score: mean over groups of each group's false-alarm rate (windows in which AWS only delivers logs are never counted). Detection score:
  mean over the groups that contain attacks.
* Rule: v3 uses the share with the highest detection score among those whose false-alarm score is at most 0.1 points above that of s = 0. If no share
  beats s = 0 on detection, v3 is trained on virtual accounts only.
* Stated in advance: lab_f5, lab_dev and lab_f6 were written by the same author with the same tools, so leaving one out still trains on its siblings.
  Their figures will look better than those of the real groups for that reason.

## v3: where-memory (written 2026-12-02 11:4x, before any v3 candidate was trained and before any F7 scenario was written)
* What changes (contract 1.4, both Lambdas must be redeployed). (a) A *folder* is the first one or two parts of an object key, digits replaced by
  `#` and long hexadecimal names by `*` (so date and run folders stay the same folder). (b) Learned per principal: the folders and buckets it used in
  the learning period; learned per account: the folders and buckets anybody used, and how often. (c) Requests made through presigned links are
  counted (CloudTrail `additionalEventData.AuthenticationMethod = QueryString`; access logs: authentication type `QueryString`).
  Six where-features and one presigned feature are added to v2's 36. A principal's own memory counts in proportion to its history (n / (n + 20)
  windows), so a new identity is judged only by the account's memory, never as "everything is new".
* Training: virtual accounts get buckets, folders, home folders per principal, shared team folders, occasional legitimate exploration, new
  projects after the learning period, and dormant data. Attacks are aimed at the victim's own folders (40 %), other people's folders (35 %) or
  dormant and non-existent ones (25 %); an intruder at popular (40 %), other (35 %) or dormant (25 %) ones. Real data: as decided by the all-data rule.
* Candidates (4): account memory on or off (personal memory only) x stage-2 alert budget {0.25, 0.5} %.
* Development suite: v2's eight false-alarm rates and seven detection rates. Laboratory bucket names are made stable (the per-recording suffix is
  removed) and laboratory attacks are re-aimed: by a user at that user's own buckets 40 %, another user's 35 %, their own fresh ones 25 %; by the
  intruder at another user's 60 %, fresh 40 %. If real data is trained on, every group's figures come from a model trained without that group.
  Also reported for every candidate: false alarms on a legitimate user left out of the learning period (development lab, every user in turn).
* Choice: the highest detection score among candidates with a false-alarm score of at most 1 % whose unknown-user false alarms (mean of users)
  are at most 2 points above v2's on the same data. If none: the lowest false-alarm score among candidates with a detection score of at least 60 %.
* The chosen setting is trained on 675 virtual accounts, 5 bags, and frozen (hashes of every source file) whatever the suite says afterwards.
* F7, fixed now, scenarios written only after the freeze, recorded after that, scored ONCE by `training/lab_eval.py` with 10 seeds: one simulated company
  whose bucket and folder names stay the same across recordings; everyday users with home folders, shared team folders, legitimate reads of other
  teams' folders, a web application that legitimately serves downloads through presigned links, new project folders during the test period, a
  new legitimate user who starts in the test period (reported separately, as before), and one-off jobs. At least 14 attack scenarios, including
  the three quiet thefts v2 misses (one folder, patient bursts, presigned links), destructive and configuration attacks. Each attack recording is
  replayed by three everyday users and by an intruder; at least 40 % of the replays by users are aimed at the victim's own home folders, where
  where-memory cannot help (enforced by the harness). The recorder writes `AuthenticationMethod` as CloudTrail does.
* Arms on identical data: v3, v2, the old per-account recipe, rules alone. Targets: at least 80 % of attack runs within 5 minutes; at most 1 % of normal
  windows, pooled and mean of users. Reported for comparison with v2: the three quiet thefts by learned users and by the intruder; attacks on the
  victim's own folders and on other folders; the new user's false alarms; flAWS2.
* Decision: v3 replaces v2 as the recommended model only if it meets both targets on F7 AND catches more attack runs than v2 on F7 with no more
  pooled false alarms. Otherwise v2 stays recommended, and that is what is reported.
* 2026-12-02 12:3x, clarifications made BEFORE any v3 candidate was scored. (1) "Aimed at the victim's own buckets" means the victim's own folders:
  the harness moves each attacked key into one of the folders the victim used in its learning recordings, so where-memory cannot help there;
  "another user's" means folders another user works in and the victim never does. (2) The v3 suite counts false alarms on scored windows only
  (log delivery excluded, the dilution of 2026-12-01), so its eight rates are not numerically comparable with the v2 choice table; v2 is
  scored again on the same suite as the reference. (3) The harness reproduces F6 seed 0 for v2 exactly after these changes (0 of 253).
* 2026-12-02 13:xx v2 scored on the v3 suite (reference, `reports_universal/v3_selection.json`): false-alarm score 5.24 %, detection score 80.7 %, unknown users 33.3 %
  (mean of users). With log delivery excluded, ariel's later blocks have only 41 scored windows, 8 of which are the attacker's own set-up and
  clean-up labelled normal: rates 19.5 % and 22.0 % for any model. So no candidate can meet the 1 % limit and the written fallback decides (lowest
  false-alarm score among candidates with a detection score of at least 60 %). Noted before any v3 candidate was scored; the rule is not changed.
* 2026-12-02 13:xx all-data study done (`reports_universal/alldata_study.json`, 17 models). Scores, leave one group out: s = 0: false-alarm 13.43 %,
  detection 84.5 %; s = 0.15: 13.43 %, 86.3 %; s = 0.35: 13.44 %, 87.3 %. By the rule: s = 0.35. The false-alarm score is high for every share because of
  ariel's 41 scored later windows (8 are the attacker's set-up) and Invictus's 3 normal windows (2 flagged). The four real groups give the same flags
  with and without real data; checked: the models differ (stage-2 probability on ariel_test up to 0.33 apart, one model alert differs) but no flag
  changes. All the gain is in the three laboratories, which share their author: intruder caught on lab_dev 80 % -> 93 %, lab_f5 84 % -> 93 %,
  lab_f6 70 % -> 74 %. SANS gave no scored normal window and Invictus too few windows to learn from; they contribute one attack (Invictus) or nothing.
* CORRECTION to the line above: Invictus has 6 scored normal windows, 4 of them flagged (Terraform set-up), not 3 and 2.
* 2026-12-02 14:xx BUG found in the v3 suite after its first run (kept in `reports_universal/v3_selection_before_fix.json`): the rate "ariel, same activity by
  new identities" renamed AWS log-delivery services too, so their windows were scored while the denominator stayed that of the original windows. One
  candidate showed 190 %. Fixed in `training/realdata.py` (log delivery keeps its name); the suite is run again on the SAME trained models (no retraining,
  no other change) and the rule applied again. The same fault was in the all-data study (its ariel rate is re-checked) and, with diluted denominators that
  hid it, in the v2 suite. Seen in the first run and true whatever the fix: account memory flags 78-83 % of an unknown user's normal windows (v2: 33 %),
  because a newcomer working in a bucket nobody used looks like a raid on dormant data.
* 2026-12-02 14:xx all-data study, ariel re-scored with the fix (models refitted identically): every figure unchanged (v2-feature models never flagged
  renamed log delivery), choice still 0.35 (previous values kept under `before_fix` in the json). The model trained on everything with the v2 recipe is
  saved as `artifacts/universal_v2_alldata` (manifest 44c1f808...); it is not recommended over v2. Report: `reports_universal/S3_Sentinel_All_Data_Report.pdf`.
* 2026-12-02 15:xx v3 suite after the fix (`reports_universal/v3_selection.json`). False-alarm score / detection score / unknown users (mean of users):
  v2 5.2433 % / 80.65 % / 33.3 %; acct b0.25 5.2521 % / 83.64 % / 78.3 %; acct b0.5 8.4957 % / 86.12 % / 83.3 %; own b0.25 5.2543 % / 81.69 % / 32.3 %;
  own b0.5 5.3186 % / 82.89 % / 34.5 %. No candidate meets 1 %, so the fallback decides; AS WRITTEN it chooses acct b0.25, by 0.0022 points of
  false-alarm score (the virtual-account rate, 0.335 % against 0.343 %).
* DEVIATION, declared before any final model was trained and before any F7 scenario was written: v3 is own b0.25 (personal memory only, budget
  0.25 %), not acct b0.25. Reason: the fallback lacks the unknown-user guard of the first branch, an oversight of this protocol; the literal choice
  wins by a difference far below the noise of the score and flags 78 % of a legitimate stranger's normal windows (v2: 33 %), which the guard exists to
  prevent; own b0.25 is the best candidate that passes the guard and is second by the rule's own score. To keep the deviation testable, the literal
  choice is trained and frozen the same way (`artifacts/universal_v3_account`) and scored on F7 as an extra arm, for information only. The decision
  rule for F7 applies to v3 = own b0.25 alone, as written above.
* 2026-12-02 16:xx final v3 trained (`artifacts/universal_v3`, manifest 16fd31c7...): 651 usable virtual accounts from 675 seeds (the protocol says 675 accounts;
  v2 used 700 seeds for 675; not retrained for this), 15 real and laboratory accounts, real share 0.35, 5 bags; 246,014 normal and 172,738 attack rows.
  161 tests pass on the final code.
* 2026-12-02 14:51:56 (computer clock, +05:30) v3 and v3_account FROZEN: `reports_universal/FROZEN_v3.txt` (53 files: both models, every source and test
  file, this protocol), source in `reports_universal/frozen_v3_source.zip`. v3_account manifest 8af4be4e... No F7 scenario existed at this moment.
* CORRECTION: the hours written in today's entries ("13:xx" to "16:xx") were estimates and several are later than the real clock. The order of the
  entries is right; the freeze stamp above is the only exact time. From here on, times are read from the computer.
* 2026-12-02 15:03 F7 written after the freeze (`training/redteam_lab_f7.py`, sha256 1e6e346b7c100fe1...): 16 everyday users (a web application serving
  downloads through presigned links, a payroll run reading a whole payroll folder, a project lead opening new folders, a new hire from day 8 and a one-off
  migration, both reported separately) and 17 attack scenarios. Smoke test: every scenario run once into a scratch folder to see that the recorder
  captured its calls (counts, folders, presigned requests, SSE-C headers, risky-change flags); no model was loaded; no change was needed.
* 2026-12-02 15:04 flAWS2 scored once (`reports_universal/flaws2_check.json`), models as shipped (no learning period exists): 22 S3 events, 6 windows.
  v3 and v2 alike: the 2 windows of the stolen role credentials (one ListBuckets, one ListObjects) are NOT flagged; the 4 windows of anonymous website reads
  are flagged by the anonymous-access rule (no learning period told it the site is public). A single listing call cannot be told from normal work by
  these features; a new source address would be the signal, and it is not in the contract.
* 2026-12-02 15:31 F7 recorded: 388 recordings (68 attack: 17 scenarios x 4; 320 everyday: 16 users x 20), no tool error. Scoring ONCE now
  (`training/lab_eval.py --where --cycle`, 10 seeds; arms v3, v2, v3_account for information, old recipe, rules alone), after checking the freeze.
* 2026-12-02 15:48 F7 scored ONCE (`reports_universal/F7_v3.json`, data 4f84c85f..., freeze intact: 0 of 53 files changed). Attack runs caught within 5 min /
  normal windows flagged (pooled; mean of users) / new hire (separate) / migration (separate):
  v3 80.9 % (seeds 77.2-83.1; learned users 85.7 %, intruder 69.7 %) / 6 of 3,570 (0.17 %; 0.42 %) / 0 of 187 / 2 of 5.
  v2 74.2 % (71.3-78.3) / 1 of 3,570 (0.03 %; 0.06 %) / 0 of 187 / 2 of 5.
  v3_account (information only) 84.6 % (82.4-87.1; intruder 85.2 %) / 2 of 3,570 / 0 of 187 / 3 of 5.
  Old recipe 93.0 % / 55 of 3,570 (1.55 %; 8.4 %) / 118 of 187. Rules alone 29.4 % / 0.
* DECISION by the rule written before F7: v3 meets both targets (v2 misses the attack target), catches more attack runs than v2, but has MORE pooled false
  alarms (6 against 1). The rule requires no more, so v3 does NOT replace v2: v2 stays the recommended model. All six are the analyst (6 of its 103
  windows), who legitimately reads other teams' folders and whole days of raw data.
* The deviation is NOT supported by F7: the rule's literal choice (account memory) caught more (84.6 %) with fewer false alarms (2) and did not flag the new
  hire, who worked on shared data. Its advantage is mostly an intruder raiding buckets nobody used (100 % of 375 runs aimed so; v3 67 %). The development lab
  showed the other side (78 % of a stranger's normal windows flagged when the stranger works in buckets nobody used). Both are reported; neither changes
  the decision.
* Quiet thefts (v3 / v2 / v3_account), all replays: one folder 45 / 38 / 62 %, patient bursts 43 / 32 / 57 %, presigned links 56 / 38 / 66 %, slow drip
  31 / 20 / 44 %; by the intruder alone v3 0-19 %, v2 0 %, v3_account 45-52 %. Attacks aimed into the victim's own folders: v3 82 %, v2 77 %, v3_account 79 %.
* 2026-12-02 16:00 after F7 (nothing here changes any result): `scripts/collect_aws.py train` now fits v2, v3 and v3_account to the account's own logs (plus one
  model from scratch), so the account's data can decide between them; a test scoring v3 through the Lambda's own store was added; 162 tests pass; the Lambda
  package carries the 1.4 source. Report: `reports_universal/S3_Sentinel_Version_3_Report.pdf`.
