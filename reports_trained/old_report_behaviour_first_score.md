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
| ariel | yes | 28 | forest | ON | pass | pass | no | 11/200 (5.5%) | 30.1/40 (24-36) | 31.4/772 (16-72) | 27/40 |
| ariel_combined | yes | 28 | forest | ON | pass | pass | no | 11/200 (5.5%) | 14.6/40 (7-24) | 13.7/772 (7-25) | 13/40 |
| flaws | yes | 28 | none | ON | pass | pass | no | 98/3583 (2.7%) | 35.0/40 (35-35) | 718.4/772 (640-750) | 35/40 |
| honeybucket | yes | 28 | none | ON | pass | pass | no | n/a | 20.3/40 (20-23) | 406.1/772 (152-509) | 20/40 |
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
| ariel | simulated attacks | 100.0% as simulated, 100.0% at usual times; stage 1 alone 84.9% and 81.3% | - | pass |
| ariel | ariel_test | 67.5% to 67.5% | 3.2% to 3.2% | pass |
| ariel_combined | own later data | - | 5.5% to 5.5% | pass |
| ariel_combined | simulated attacks | 100.0% as simulated, 100.0% at usual times; stage 1 alone 84.9% and 81.3% | - | pass |
| ariel_combined | ariel_test | 32.5% to 32.5% | 1.9% to 1.9% | pass |
| flaws | own later data | - | 2.7% to 2.7% | pass |
| flaws | ariel_test | 87.5% to 87.5% | 96.6% to 96.6% | pass |
| honeybucket | ariel_test | 50.0% to 50.0% | 49.0% to 49.0% | pass |

## 2c. Identity check

The same attacks carried out by each user the model knows, and by a new user; and normal activity as if done by new users. Fails if known users lose more than 15% of recall, or if normal activity by a new user is flagged more than 5% (or 5% above the usual rate).

| model | data | caught as recorded | caught, by known users (mean) | caught, by a new user | false alarms | false alarms, new users | result |
|---|---|---|---|---|---|---|---|
| ariel | synthetic behaviours, own later data | - | 99.2% | 96.5% | 5.5% | 6.5% | pass |
| ariel | ariel_test | 65.8% | 86.9% | 63.2% | 3.1% | 3.1% | pass |
| ariel_combined | synthetic behaviours, own later data | - | 99.2% | 96.5% | 5.5% | 6.5% | pass |
| ariel_combined | ariel_test | 23.7% | 77.6% | 21.1% | 1.8% | 1.9% | pass |
| flaws | own later data | - | - | - | 2.7% | 2.7% | pass |
| flaws | ariel_test | 86.8% | 92.7% | 86.8% | 96.6% | 96.6% | pass |
| honeybucket | ariel_test | 47.4% | 54.6% | 47.4% | 49.0% | 49.0% | pass |

## 2d. Same user

Only users who have both attack and normal windows, so recognising the user cannot help. Mean over seeds.

| model | data | attack windows caught | normal windows flagged |
|---|---|---|---|
| ariel | ariel_test | 28.1/38 (22-34) | 18.1/43 (13-26) |
| ariel_combined | ariel_test | 12.6/38 (5-22) | 12.3/43 (6-23) |
| flaws | ariel_test | 33.0/38 (33-33) | 28.0/43 (28-28) |
| honeybucket | ariel_test | 18.3/38 (18-21) | 23.3/43 (20-26) |

## 3. Real attack sources (windows caught)

Models that use these sources are scored leave-one-source-out, so nothing is tested on its own training data.

| model | honeybucket | ec2_proxy_exfil | splunk_exfil | splunk_kms_reencrypt | splunk_bucket_delete | splunk_datasync_exfil | splunk_bucket_versioning | splunk_public_bucket | splunk_lifecycle |
|---|---|---|---|---|---|---|---|---|---|
| ariel | 278/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| ariel_combined | 278/294 | 0/5 | 0/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| flaws | 288/294 | 5/5 | 1/1 | 1/1 | 2/2 | 1/3 | 1/1 | 5/5 | 4/4 |
| honeybucket | - | 0/5 | 0/1 | 1/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |

## 4. What helps

Mean over seeds. Do not pick the best row and quote it: the test set is small and choosing on it would be overfitting.

| recipe | stage2 | real_attacks | test | recall_mean | recall_min | recall_max | same_user_caught | same_user_false | worst_clock_recall_mean | fpr_mean | future_fpr_mean |
|---|---|---|---|---|---|---|---|---|---|---|---|
| behaviour | none | False | ariel_test | 0.275 | 0.2 | 0.325 | 9.0/38 | 11.6/43 | 0.275 | 0.0168 | 0.034 |
| behaviour | forest | False | ariel_test | 0.785 | 0.6 | 0.9 | 29.4/38 | 19.4/43 | 0.785 | 0.0417 | 0.059 |
| behaviour | forest | True | ariel_test | 0.45 | 0.275 | 0.6 | 16.0/38 | 11.8/43 | 0.45 | 0.0171 | 0.06 |
| old: volume + identity | none | False | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0327 | 0.055 |
| old: volume + identity | forest | False | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0334 | 0.055 |
| old: volume + identity | forest | True | ariel_test | 0.755 | 0.65 | 0.875 | 28.2/38 | 24.8/43 | 0.755 | 0.0329 | 0.055 |
| old: + time | none | False | ariel_test | 0.585 | 0.475 | 0.7 | 21.4/38 | 24.6/43 | 0.505 | 0.0332 | 0.036 |
| old: + time | forest | False | ariel_test | 0.675 | 0.475 | 0.925 | 25.0/38 | 25.2/43 | 0.505 | 0.0355 | 0.039 |
| old: + time | forest | True | ariel_test | 0.735 | 0.575 | 0.925 | 27.4/38 | 25.0/43 | 0.575 | 0.0358 | 0.055 |

## 5. Pins (EXPECTED_MANIFEST_SHA256)

| model | sha256 |
|---|---|
| ariel | d1ebee80b5b9043354c5cd2fa52083f24cd096d7db038d3bce5553c06aa85f48 |
| ariel_combined | 4345b11f5430811e500548bcd0956f2506c7ec1223f5c5bd8814994239de0c50 |
| flaws | db3ed4ab5e838677834dab51def3f96044a9178a47bf478147af740d65f83752 |
| honeybucket | 307ac3c5018cb526ced1c7274819c4e2a99118d0026d31509a903a6d95cca1c6 |
