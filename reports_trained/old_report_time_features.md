# Training report

Alerts are medium/high Risk Decisions at the 1% budget. Ratios are shown only when both sides exist. 'Future false alarms' = trained on the first 70% of the period, tested on the last 30%.

## 1. Datasets

| dataset | role | S3 events | duplicates dropped | windows | days | verdict | why |
|---|---|---|---|---|---|---|---|
| ariel | normal | 4070 | 2 | 678 | 5 | EXPERIMENTAL | only 662 normal windows (want 2000+ for stable thresholds); only 5 active days (want 14+) |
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

| model | trained | stage 2 | real attack rows | anonymous rule | future false alarms | ariel_test: attacks caught | ariel_test: false alarms |
|---|---|---|---|---|---|---|---|
| ariel | yes | forest | 0 | ON | 13/200 (6.5%) | 36/40 (95% CI [0.769, 0.96]) | 27/772 |
| ariel_combined | yes | forest | 140 | ON | 13/200 (6.5%) | 36/40 (95% CI [0.769, 0.96]) | 27/772 |
| flaws | yes | none | 0 | ON | 79/3583 (2.2%) | 9/40 (95% CI [0.123, 0.375]) | 23/772 |
| honeybucket | yes | none | 0 | ON | n/a | 35/40 (95% CI [0.739, 0.945]) | 736/772 |
| ec2_proxy_exfil | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_exfil | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_kms_reencrypt | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_bucket_delete | not trained: 2 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_datasync_exfil | not trained: 3 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_bucket_versioning | not trained: 1 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_public_bucket | not trained: 5 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |
| splunk_lifecycle | not trained: 4 windows; at least 50 are needed to fit a model |  |  |  |  |  |  |

## 3. Real attack sources (windows caught)

Models that use these sources are scored leave-one-source-out, so nothing is tested on its own training data.

| model | honeybucket | ec2_proxy_exfil | splunk_exfil | splunk_kms_reencrypt | splunk_bucket_delete | splunk_datasync_exfil | splunk_bucket_versioning | splunk_public_bucket | splunk_lifecycle |
|---|---|---|---|---|---|---|---|---|---|
| ariel | 279/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| ariel_combined | 279/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| flaws | 278/294 | 0/5 | 1/1 | 0/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |
| honeybucket | - | 2/5 | 0/1 | 1/1 | 0/2 | 0/3 | 0/1 | 0/5 | 0/4 |

## 4. What helps

Mean over seeds. Do not pick the best row and quote it: the test set is small and choosing on it would be overfitting.

| features | stage2 | real_attacks | test | recall_mean | recall_min | recall_max | fpr_mean | future_fpr_mean |
|---|---|---|---|---|---|---|---|---|
| contract_1.1 | none | False | ariel_test | 0.9 | 0.9 | 0.9 | 0.035 | 0.05 |
| contract_1.1 | logistic | False | ariel_test | 0.908 | 0.9 | 0.925 | 0.1576 | 0.0583 |
| contract_1.1 | logistic | True | ariel_test | 0.908 | 0.9 | 0.925 | 0.1019 | 0.06 |
| contract_1.1 | forest | False | ariel_test | 0.9 | 0.9 | 0.9 | 0.0384 | 0.055 |
| contract_1.1 | forest | True | ariel_test | 0.9 | 0.9 | 0.9 | 0.0359 | 0.055 |
| no_time | none | False | ariel_test | 0.45 | 0.45 | 0.45 | 0.0311 | 0.045 |
| no_time | logistic | False | ariel_test | 0.45 | 0.45 | 0.45 | 0.032 | 0.2717 |
| no_time | logistic | True | ariel_test | 0.45 | 0.45 | 0.45 | 0.032 | 0.3333 |
| no_time | forest | False | ariel_test | 0.45 | 0.45 | 0.45 | 0.0328 | 0.075 |
| no_time | forest | True | ariel_test | 0.45 | 0.45 | 0.45 | 0.032 | 0.0617 |
| contract_1.0 | none | False | ariel_test | 0.9 | 0.9 | 0.9 | 0.0337 | 0.055 |
| contract_1.0 | logistic | False | ariel_test | 0.9 | 0.9 | 0.9 | 0.0337 | 0.135 |
| contract_1.0 | logistic | True | ariel_test | 0.9 | 0.9 | 0.9 | 0.0337 | 0.1417 |
| contract_1.0 | forest | False | ariel_test | 0.9 | 0.9 | 0.9 | 0.0346 | 0.0583 |
| contract_1.0 | forest | True | ariel_test | 0.9 | 0.9 | 0.9 | 0.0341 | 0.0567 |

## 5. Pins (EXPECTED_MANIFEST_SHA256)

| model | sha256 |
|---|---|
| ariel | a7512d2bbfb470bdd99c737e3d1ec9f35255bb2433e6c0db4a8b7d759c738965 |
| ariel_combined | f92644cb12e7df0de0b2f35c56435fe1891651b684bbcb6bab0896932edb1aff |
| flaws | 04583b751b379088e4783777df3329721ae4e36a846f795baab413413d90d3cf |
| honeybucket | 4fb22abfacb912f109e0f41c3449d00e906db898903d8e5259d6a2e3a3c333c4 |
