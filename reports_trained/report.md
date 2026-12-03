# Training report

Alerts are medium/high Risk Decisions at the 1% budget. Ratios are shown only when both sides exist. 'Future false alarms' = trained on the first 70% of the period, tested on the last 30%.

## 1. Datasets

| dataset | role | S3 events | duplicates dropped | windows | days | verdict | why |
|---|---|---|---|---|---|---|---|
| ariel | normal | 4070 | 2 | 678 | 5 | EXPERIMENTAL | only 662 normal windows (want 2000+ for stable thresholds); only 5 active days (want 14+); only 5 of 7 weekdays seen |
| ariel_test | test | 8866 | 4 | 812 | 3 | TEST_ONLY | held out: never trained on |
| flaws | normal | 76117 | 11874 | 11944 | 1199 | EXPERIMENTAL | normal data never contains get_count, put_count, delete_count (S3 data events off?); simulated attacks are trivially separable here: stage 2 and simulated scores are meaningless; public CTF account: much of the 'normal' traffic is attackers |
| honeybucket | attack | 301 | 0 | 294 | 218 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn |
| ec2_proxy_exfil | attack | 11 | 0 | 5 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 5 windows (a model needs at least 50) |
| splunk_exfil | attack | 100 | 0 | 1 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 1 windows (a model needs at least 50) |
| splunk_kms_reencrypt | attack | 2 | 0 | 1 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 1 windows (a model needs at least 50) |
| splunk_bucket_delete | attack | 4 | 4 | 2 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 2 windows (a model needs at least 50) |
| splunk_datasync_exfil | attack | 3 | 0 | 3 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 3 windows (a model needs at least 50) |
| splunk_bucket_versioning | attack | 1 | 1 | 1 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 1 windows (a model needs at least 50) |
| splunk_public_bucket | attack | 9 | 0 | 5 | 1 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 5 windows (a model needs at least 50) |
| splunk_lifecycle | attack | 5 | 0 | 4 | 4 | ATTACK_ONLY | attack-only data: there is no normal behaviour in it to learn; only 4 windows (a model needs at least 50) |
| splunk_snapshot_exfil | attack | 0 |  | 0 |  | UNUSABLE | no S3 events found (S3 DATA events must be enabled in the trail) |

## 2. Models

| model | trained | features | stage 2 | anonymous rule | clock check | identity check | deployable | future false alarms | ariel_test: caught, mean of seeds (range) | ariel_test: false alarms, mean (range) | ariel_test: caught by the saved model |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ariel | yes | 28 | forest | ON | pass | pass | no | 11/200 (5.5%) | 31.1/40 (24-36) | 25.8/772 (24-27) | 35/40 |
| ariel_combined | yes | 28 | forest | ON | pass | **FAIL** | no | 11/200 (5.5%) | 26.5/40 (24-36) | 25.5/772 (21-27) | 26/40 |
| flaws | yes | 28 | none | ON | pass | pass | no | 111/3583 (3.1%) | 35.0/40 (35-35) | 707.7/772 (612-745) | 35/40 |
| honeybucket | yes | 28 | none | ON | pass | **not tested** | no | n/a | 27.5/40 (20-39) | 521.0/772 (517-538) | 37/40 |
| ec2_proxy_exfil | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_exfil | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_kms_reencrypt | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_bucket_delete | not trained: 2 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_datasync_exfil | not trained: 3 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_bucket_versioning | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_public_bucket | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |
| splunk_lifecycle | not trained: 4 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |  |

No confidence interval is given for ariel_test: its attacks come from only 1 day(s), so one would not describe how the model does on any other day. Quote the mean and range, not the saved model alone.

## 2b. Clock check

The same activity scored with only its date or time of day moved. A model that detects behaviour gives the same answer; a spread above 10% fails and blocks 'deployable'.

| model | data | attacks caught | false alarms | result |
|---|---|---|---|---|
| ariel | own later data | - | 5.5% to 5.5% | pass |
| ariel | simulated attacks | 96.3% as simulated, 99.9% at usual times; stage 1 alone 82.3% and 73.7% | - | pass |
| ariel | ariel_test | 87.5% to 87.5% | 3.5% to 3.5% | pass |
| ariel_combined | own later data | - | 5.5% to 5.5% | pass |
| ariel_combined | simulated attacks | 96.3% as simulated, 99.9% at usual times; stage 1 alone 82.3% and 73.7% | - | pass |
| ariel_combined | ariel_test | 65.0% to 65.0% | 3.5% to 3.5% | pass |
| flaws | own later data | - | 3.1% to 3.1% | pass |
| flaws | ariel_test | 87.5% to 87.5% | 96.6% to 96.6% | pass |
| honeybucket | ariel_test | 92.5% to 92.5% | 68.9% to 68.9% | pass |

## 2c. Identity check

The same attacks carried out by each user the model has learned (its own baseline is in the model), and by a new user; and normal activity as if done by new users. Fails if recall differs by more than 15% between as recorded, learned users (mean) and a new user, or if normal activity by a new user is flagged more than 5% (or 5% above the usual rate). Users who are active in the scored data but not learned are shown for information only. A check that could not test any learned user is not a pass.

| model | data | caught as recorded | caught, by learned users | caught, by a new user | caught, by active users it has not learned | false alarms | false alarms, new users | result |
|---|---|---|---|---|---|---|---|---|
| ariel | synthetic behaviours, own later data | - | 91.8% (4 users: 87%-98%) | 91.6% | - | 5.5% | 5.5% | pass |
| ariel | ariel_test | 84.2% | 88.8% (4 users: 87%-92%) | 84.2% | 90.4% (3 users: 90%-92%) | 3.5% | 3.5% | pass |
| ariel_combined | synthetic behaviours, own later data | - | 91.8% (4 users: 87%-98%) | 91.6% | - | 5.5% | 5.5% | pass |
| ariel_combined | ariel_test | 60.5% | 80.9% (4 users: 74%-87%) | 60.5% | 89.5% (3 users: 87%-92%) | 3.5% | 3.4% | **FAIL** |
| flaws | own later data | - | - | - | - | 3.1% | 2.9% | pass |
| flaws | ariel_test | 86.8% | 82.7% (7 users: 58%-87%) | 86.8% | 93.4% (4 users: 90%-97%) | 96.6% | 96.6% | pass |
| honeybucket | ariel_test | 92.1% | - | 92.1% | 96.1% (4 users: 92%-97%) | 68.9% | 68.9% | **not tested** |

## 2d. Same user

Only users who have both attack and normal windows, so recognising the user cannot help. Mean over seeds.

| model | data | attack windows caught | normal windows flagged |
|---|---|---|---|
| ariel | ariel_test | 29.1/38 (22-34) | 24.4/43 (22-25) |
| ariel_combined | ariel_test | 24.5/38 (22-34) | 24.2/43 (20-25) |
| flaws | ariel_test | 33.0/38 (33-33) | 28.0/43 (28-28) |
| honeybucket | ariel_test | 25.5/38 (18-37) | 27.5/43 (24-40) |

## 3. Real attack sources (windows caught)

Models that use these sources are scored leave-one-source-out, so nothing is tested on its own training data.

| model | honeybucket | ec2_proxy_exfil | splunk_exfil | splunk_kms_reencrypt | splunk_bucket_delete | splunk_datasync_exfil | splunk_bucket_versioning | splunk_public_bucket | splunk_lifecycle |
|---|---|---|---|---|---|---|---|---|---|
| ariel | 278/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| ariel_combined | 278/294 | 0/5 | 0/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| flaws | 291/294 | 5/5 | 1/1 | 1/1 | 2/2 | 1/3 | 1/1 | 5/5 | 4/4 |
| honeybucket | - | 0/5 | 0/1 | 1/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |

## 4. What helps

Mean over seeds. Do not pick the best row and quote it: the test set is small and choosing on it would be overfitting.

| recipe | stage2 | real_attacks | test | recall_mean | recall_min | recall_max | same_user_caught | same_user_false | worst_clock_recall_mean | fpr_mean | future_fpr_mean |
|---|---|---|---|---|---|---|---|---|---|---|---|
| behaviour | none | False | ariel_test | 0.685 | 0.6 | 0.9 | 25.4/38 | 24.6/43 | 0.685 | 0.034 | 0.033 |
| behaviour | forest | False | ariel_test | 0.78 | 0.6 | 0.9 | 29.2/38 | 24.6/43 | 0.78 | 0.034 | 0.058 |
| behaviour | forest | True | ariel_test | 0.685 | 0.6 | 0.9 | 25.4/38 | 24.6/43 | 0.685 | 0.034 | 0.058 |
| old: volume + identity | none | False | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0327 | 0.055 |
| old: volume + identity | forest | False | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0332 | 0.055 |
| old: volume + identity | forest | True | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0332 | 0.055 |
| old: + time | none | False | ariel_test | 0.585 | 0.475 | 0.7 | 21.4/38 | 24.6/43 | 0.505 | 0.0332 | 0.036 |
| old: + time | forest | False | ariel_test | 0.66 | 0.475 | 0.85 | 24.4/38 | 25.2/43 | 0.505 | 0.0358 | 0.041 |
| old: + time | forest | True | ariel_test | 0.72 | 0.6 | 0.9 | 26.8/38 | 25.2/43 | 0.6 | 0.036 | 0.055 |

## 5. Pins (EXPECTED_MANIFEST_SHA256)

| model | sha256 |
|---|---|
| ariel | 85a8a2fa2fc8b8e99ed0fb4ac00d8df3dc153e816f2c78f01ecfbf281b768281 |
| ariel_combined | 85b878d6722cb5ef475db1404365e57c95e152f85cd6969eee6abc02e259d1fe |
| flaws | 9d7c788d00a79b209c3302bc46351e0df6f7d895461c735362b72bf684b73c21 |
| honeybucket | e4577845c4d37bd36d78eee605414892b594b47c33bc0ef3c1c66c661c3214a9 |
