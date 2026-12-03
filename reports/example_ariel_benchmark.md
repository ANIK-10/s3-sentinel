> **Caveats (added by hand):** 662 benign windows only, stitched from two different periods (`split=blocks` used). Simulated attacks are volume anomalies by construction, so the unsupervised z-score baseline looks strong. On the 40 REAL attack windows stage 2 adds nothing over stage 1. Realised false-alarm rate on held-out data was 2-9% vs the 1% budget. Re-run on your own account's CloudTrail before trusting any number.

# S3 Sentinel benchmark

Alert budget: 1.0% of benign windows. Precision/recall/FPR are per 1-minute window; `episode_recall` = share of attack episodes with at least one window flagged; `first_window` = flagged in the very first minute (early warning). **Attacks in the held-out test are simulated** (training/simulator.py) unless a table says 'real labels'.

## ariel_cloud_log_sampling


train windows 398, held-out windows 264, simulated test attacks: 120 episodes / 1451 windows (took 195.0s)

### Models on the simulated held-out attacks

| model | kind | deployable | precision | recall | fpr | episode_recall | first_window_recall | median_delay_windows |
|---|---|---|---|---|---|---|---|---|
| iforest | unsupervised | True | 0.976 | 0.303 | 0.0417 | 0.525 | 0.433 | 0.0 |
| lof | unsupervised | False | 0.677 | 0.014 | 0.0379 | 0.058 | 0.05 | 0.0 |
| ocsvm | unsupervised | False | 0.992 | 0.646 | 0.0303 | 0.825 | 0.775 | 0.0 |
| maxz | unsupervised | True | 0.992 | 0.946 | 0.0417 | 0.992 | 0.992 | 0.0 |
| rules only | rules | True | 0.989 | 0.418 | 0.0265 | 0.725 | 0.683 | 0.0 |
| stage2-logistic | supervised(simulated) | True | 0.981 | 0.731 | 0.0758 | 0.917 | 0.8 | 0.0 |
| two-stage (logistic) Risk Decision | deployed | True | 0.979 | 0.757 | 0.0909 | 0.917 | 0.817 | 0.0 |
| stage2-forest | supervised(simulated) | True | 0.995 | 0.74 | 0.0189 | 0.958 | 0.683 | 0.0 |
| two-stage (forest) Risk Decision | deployed | True | 0.99 | 0.751 | 0.0417 | 0.958 | 0.733 | 0.0 |
| stage1 only (iforest) Risk Decision | deployed (v1) | True | 0.981 | 0.402 | 0.0417 | 0.625 | 0.567 | 0.0 |
| hgb (research only) | supervised(simulated) | False | 0.993 | 0.724 | 0.0265 | 0.833 | 0.458 | 0.0 |

### Episode recall by attack scenario

| scenario | stage1_only | two-stage (logistic) | two-stage (forest) | first_window_two-stage |
|---|---|---|---|---|
| anonymous_exfil | 1.0 | 1.0 | 1.0 | 1.0 |
| exfil_then_delete | 1.0 | 1.0 | 1.0 | 1.0 |
| get_put_delete | 1.0 | 1.0 | 1.0 | 1.0 |
| kms_reencrypt | 0.7 | 1.0 | 1.0 | 1.0 |
| low_and_slow_copy | 0.4 | 1.0 | 1.0 | 0.2 |
| low_and_slow_delete | 0.0 | 1.0 | 1.0 | 1.0 |
| low_and_slow_sse_c | 1.0 | 1.0 | 1.0 | 1.0 |
| mass_delete | 0.4 | 1.0 | 1.0 | 1.0 |
| recon_probe | 1.0 | 1.0 | 1.0 | 1.0 |
| sse_c_overwrite | 1.0 | 1.0 | 1.0 | 1.0 |
| sub_baseline_copy | 0.0 | 0.0 | 0.5 | 0.0 |
| sub_baseline_delete | 0.0 | 1.0 | 1.0 | 0.6 |

### Leave-one-scenario-out (stage 2 never saw this attack type)

| scenario | two-stage (logistic) unseen | two-stage (forest) unseen |
|---|---|---|
| anonymous_exfil | 1.0 | 1.0 |
| exfil_then_delete | 1.0 | 1.0 |
| get_put_delete | 1.0 | 1.0 |
| kms_reencrypt | 1.0 | 1.0 |
| low_and_slow_copy | 1.0 | 1.0 |
| low_and_slow_delete | 1.0 | 1.0 |
| low_and_slow_sse_c | 1.0 | 1.0 |
| mass_delete | 1.0 | 1.0 |
| recon_probe | 1.0 | 1.0 |
| sse_c_overwrite | 1.0 | 1.0 |
| sub_baseline_copy | 0.0 | 0.0 |
| sub_baseline_delete | 0.6 | 0.3 |

### REAL labels (40 attack windows of 812)

| model | precision | recall | fpr | flagged |
|---|---|---|---|---|
| stage1 only (iforest) alert | 0.567 | 0.85 | 0.0337 | 60 |
| rules only | 0.808 | 0.525 | 0.0065 | 26 |
| lof | 0.0 | 0.0 | 0.0 | 0 |
| ocsvm | 0.633 | 0.475 | 0.0142 | 30 |
| maxz | 0.1 | 0.625 | 0.2927 | 251 |
| stage2-logistic alert | 0.667 | 0.05 | 0.0013 | 3 |
| two-stage (logistic) Risk Decision | 0.581 | 0.9 | 0.0337 | 62 |
| stage2-forest alert | 0.0 | 0.0 | 0.0 | 0 |
| two-stage (forest) Risk Decision | 0.581 | 0.9 | 0.0337 | 62 |
