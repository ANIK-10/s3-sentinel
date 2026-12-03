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

| model | trained | features | stage 2 | anonymous rule | clock check | deployable | future false alarms | ariel_test: caught, mean of seeds (range) | ariel_test: false alarms, mean (range) | ariel_test: caught by the saved model |
|---|---|---|---|---|---|---|---|---|---|---|
| ariel | yes | 36 | forest | ON | pass | no | 13/200 (6.5%) | 30.3/40 (26-35) | 26.1/772 (25-27) | 36/40 |
| ariel_combined | yes | 36 | forest | ON | pass | no | 13/200 (6.5%) | 30.3/40 (26-35) | 26.0/772 (25-27) | 36/40 |
| flaws | yes | 36 | none | ON | pass | no | 83/3583 (2.3%) | 18.8/40 (15-27) | 427.0/772 (357-492) | 16/40 |
| honeybucket | yes | 36 | none | ON | pass | no | n/a | 12.1/40 (3-20) | 317.2/772 (208-350) | 19/40 |
| ec2_proxy_exfil | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_exfil | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_kms_reencrypt | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_bucket_delete | not trained: 2 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_datasync_exfil | not trained: 3 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_bucket_versioning | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_public_bucket | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |
| splunk_lifecycle | not trained: 4 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |  |  |  |

No confidence interval is given for ariel_test: its attacks come from only 1 day(s), so one would not describe how the model does on any other day. Quote the mean and range, not the saved model alone.

## 2b. Clock check

The same activity scored with only its date or time of day moved. A model that detects behaviour gives the same answer; a spread above 10% fails and blocks 'deployable'.

| model | data | attacks caught | false alarms | result |
|---|---|---|---|---|
| ariel | own later data | - | 6.5% to 6.5% | pass |
| ariel | simulated attacks | 100.0% as simulated, 100.0% at usual times; stage 1 alone 81.9% and 73.8% | - | pass |
| ariel | ariel_test | 90.0% to 90.0% | 3.4% to 3.4% | pass |
| ariel_combined | own later data | - | 6.5% to 6.5% | pass |
| ariel_combined | simulated attacks | 100.0% as simulated, 100.0% at usual times; stage 1 alone 81.9% and 73.8% | - | pass |
| ariel_combined | ariel_test | 90.0% to 90.0% | 3.4% to 3.4% | pass |
| flaws | own later data | - | 2.3% to 2.3% | pass |
| flaws | ariel_test | 40.0% to 40.0% | 60.8% to 60.8% | pass |
| honeybucket | ariel_test | 47.5% to 47.5% | 42.9% to 42.9% | pass |

## 3. Real attack sources (windows caught)

Models that use these sources are scored leave-one-source-out, so nothing is tested on its own training data.

| model | honeybucket | ec2_proxy_exfil | splunk_exfil | splunk_kms_reencrypt | splunk_bucket_delete | splunk_datasync_exfil | splunk_bucket_versioning | splunk_public_bucket | splunk_lifecycle |
|---|---|---|---|---|---|---|---|---|---|
| ariel | 278/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| ariel_combined | 278/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| flaws | 279/294 | 4/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 1/5 | 0/4 |
| honeybucket | - | 0/5 | 0/1 | 1/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |

## 4. What helps

Mean over seeds. Do not pick the best row and quote it: the test set is small and choosing on it would be overfitting.

| features | stage2 | real_attacks | test | recall_mean | recall_min | recall_max | worst_clock_recall_mean | fpr_mean | future_fpr_mean |
|---|---|---|---|---|---|---|---|---|---|
| default | none | False | ariel_test | 0.755 | 0.65 | 0.875 | 0.755 | 0.0327 | 0.055 |
| default | logistic | False | ariel_test | 0.755 | 0.65 | 0.875 | 0.755 | 0.0327 | 0.086 |
| default | forest | False | ariel_test | 0.755 | 0.65 | 0.875 | 0.755 | 0.0332 | 0.055 |
| default | forest | True | ariel_test | 0.755 | 0.65 | 0.875 | 0.755 | 0.0332 | 0.055 |
| all | none | False | ariel_test | 0.905 | 0.875 | 0.925 | 0.605 | 0.0371 | 0.051 |
| all | logistic | False | ariel_test | 0.92 | 0.9 | 0.925 | 0.615 | 0.1505 | 0.06 |
| all | forest | False | ariel_test | 0.905 | 0.875 | 0.925 | 0.605 | 0.0384 | 0.055 |
| all | forest | True | ariel_test | 0.905 | 0.875 | 0.925 | 0.605 | 0.0381 | 0.055 |
| all_but_time | none | False | ariel_test | 0.43 | 0.325 | 0.5 | 0.43 | 0.0301 | 0.053 |
| all_but_time | logistic | False | ariel_test | 0.43 | 0.325 | 0.5 | 0.43 | 0.0303 | 0.223 |
| all_but_time | forest | False | ariel_test | 0.43 | 0.325 | 0.5 | 0.43 | 0.0316 | 0.053 |
| all_but_time | forest | True | ariel_test | 0.5 | 0.325 | 0.6 | 0.5 | 0.0314 | 0.054 |

## 5. Pins (EXPECTED_MANIFEST_SHA256)

| model | sha256 |
|---|---|
| ariel | 231d30a029a974ef5c22160738f0a3a6344f097e6c16164207ac34a8f837f86b |
| ariel_combined | 3811312cd2894c770a3fa80a4dc653d4075984e4227f535b104679bd15a61601 |
| flaws | 70238bcaefce747694ce69ad2a17810ee547ba9192ab9fbda809e0ee8dba62c4 |
| honeybucket | 7ed774511377df2dabb1f54713ad9bea14bf0cc63c639cc8cab28777a242c50b |
