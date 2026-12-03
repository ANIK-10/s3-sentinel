# S3 Sentinel benchmark

Alert budget: 1.0% of benign windows. Precision/recall/FPR are per 1-minute window; `episode_recall` = share of attack episodes with at least one window flagged; `first_window` = flagged in the very first minute (early warning). **Attacks in the held-out test are simulated** (training/simulator.py) unless a table says 'real labels'.

## ariel_cloud_log_sampling


train windows 398, held-out windows 264, simulated test attacks: 120 episodes / 1451 windows (took 279.2s)

### Models on the simulated held-out attacks

| model | kind | deployable | precision | recall | fpr | episode_recall | first_window_recall | median_delay_windows |
|---|---|---|---|---|---|---|---|---|
| iforest | unsupervised | True | 0.984 | 0.374 | 0.0341 | 0.717 | 0.625 | 0.0 |
| lof | unsupervised | False | 0.997 | 0.505 | 0.0076 | 0.792 | 0.608 | 0.0 |
| ocsvm | unsupervised | False | 0.991 | 0.797 | 0.0379 | 0.917 | 0.883 | 0.0 |
| maxz | unsupervised | True | 0.992 | 0.946 | 0.0417 | 0.992 | 0.992 | 0.0 |
| rules only | rules | True | 0.989 | 0.418 | 0.0265 | 0.725 | 0.683 | 0.0 |
| stage2-forest | supervised(simulated) | True | 1.0 | 0.414 | 0.0 | 0.5 | 0.167 | 2.0 |
| two-stage (forest) Risk Decision | deployed | True | 0.991 | 0.666 | 0.0341 | 0.892 | 0.7 | 0.0 |
| stage1 only (iforest) Risk Decision | deployed (v1) | True | 0.987 | 0.472 | 0.0341 | 0.767 | 0.683 | 0.0 |
| hgb (research only) | supervised(simulated) | False | 1.0 | 0.466 | 0.0 | 0.558 | 0.3 | 0.0 |

### Episode recall by attack scenario

| scenario | stage1_only | two-stage (forest) | first_window_two-stage |
|---|---|---|---|
| anonymous_exfil | 1.0 | 1.0 | 1.0 |
| exfil_then_delete | 0.9 | 0.9 | 0.8 |
| get_put_delete | 1.0 | 1.0 | 1.0 |
| kms_reencrypt | 1.0 | 1.0 | 1.0 |
| low_and_slow_copy | 0.4 | 0.9 | 0.2 |
| low_and_slow_delete | 0.4 | 0.8 | 0.4 |
| low_and_slow_sse_c | 1.0 | 1.0 | 1.0 |
| mass_delete | 0.9 | 0.9 | 0.9 |
| recon_probe | 1.0 | 1.0 | 1.0 |
| sse_c_overwrite | 1.0 | 1.0 | 1.0 |
| sub_baseline_copy | 0.3 | 0.6 | 0.0 |
| sub_baseline_delete | 0.3 | 0.6 | 0.1 |

### Leave-one-scenario-out (stage 2 never saw this attack type)

| scenario | two-stage (forest) unseen |
|---|---|
| anonymous_exfil | 1.0 |
| exfil_then_delete | 0.9 |
| get_put_delete | 1.0 |
| kms_reencrypt | 1.0 |
| low_and_slow_copy | 0.8 |
| low_and_slow_delete | 1.0 |
| low_and_slow_sse_c | 1.0 |
| mass_delete | 0.9 |
| recon_probe | 1.0 |
| sse_c_overwrite | 1.0 |
| sub_baseline_copy | 0.4 |
| sub_baseline_delete | 0.4 |

### REAL labels (40 attack windows of 812)

| model | precision | recall | fpr | flagged |
|---|---|---|---|---|
| stage1 only (iforest) alert | 0.581 | 0.9 | 0.0337 | 62 |
| rules only | 0.808 | 0.525 | 0.0065 | 26 |
| lof | 0.818 | 0.225 | 0.0026 | 11 |
| ocsvm | 0.583 | 0.525 | 0.0194 | 36 |
| maxz | 0.1 | 0.625 | 0.2927 | 251 |
| stage2-forest alert | 0.0 | 0.0 | 0.0013 | 1 |
| two-stage (forest) Risk Decision | 0.578 | 0.925 | 0.035 | 64 |
