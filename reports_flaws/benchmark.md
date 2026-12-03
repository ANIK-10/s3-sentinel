# S3 Sentinel benchmark

Alert budget: 1.0% of benign windows. Precision/recall/FPR are per 1-minute window; `episode_recall` = share of attack episodes with at least one window flagged; `first_window` = flagged in the very first minute (early warning). **Attacks in the held-out test are simulated** (training/simulator.py) unless a table says 'real labels'.

## flaws_cloud_recon


train windows 7166, held-out windows 4778, simulated test attacks: 480 episodes / 6148 windows (took 652.5s)

### Models on the simulated held-out attacks

| model | kind | deployable | precision | recall | fpr | episode_recall | first_window_recall | median_delay_windows |
|---|---|---|---|---|---|---|---|---|
| iforest | unsupervised | True | 0.975 | 0.344 | 0.0115 | 0.681 | 0.535 | 0.0 |
| lof | unsupervised | False | 0.0 | 0.0 | 0.0205 | 0.0 | 0.0 | None |
| ocsvm | unsupervised | False | 0.987 | 1.0 | 0.0163 | 1.0 | 1.0 | 0.0 |
| maxz | unsupervised | True | 0.924 | 0.538 | 0.057 | 0.775 | 0.731 | 0.0 |
| rules only | rules | True | 0.983 | 0.715 | 0.0161 | 0.869 | 0.85 | 0.0 |
| stage2-logistic | supervised(simulated) | True | 0.999 | 1.0 | 0.001 | 1.0 | 1.0 | 0.0 |
| two-stage (logistic) Risk Decision | deployed | True | 0.987 | 1.0 | 0.0168 | 1.0 | 1.0 | 0.0 |
| stage2-forest | supervised(simulated) | True | 1.0 | 1.0 | 0.0002 | 1.0 | 1.0 | 0.0 |
| two-stage (forest) Risk Decision | deployed | True | 0.987 | 1.0 | 0.0163 | 1.0 | 1.0 | 0.0 |
| stage1 only (iforest) Risk Decision | deployed (v1) | True | 0.976 | 0.509 | 0.0163 | 0.773 | 0.694 | 0.0 |
| hgb (research only) | supervised(simulated) | False | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 | 0.0 |

### Episode recall by attack scenario

| scenario | stage1_only | two-stage (logistic) | two-stage (forest) | first_window_two-stage |
|---|---|---|---|---|
| anonymous_exfil | 1.0 | 1.0 | 1.0 | 1.0 |
| exfil_then_delete | 0.925 | 1.0 | 1.0 | 1.0 |
| get_put_delete | 1.0 | 1.0 | 1.0 | 1.0 |
| kms_reencrypt | 0.975 | 1.0 | 1.0 | 1.0 |
| low_and_slow_copy | 0.4 | 1.0 | 1.0 | 1.0 |
| low_and_slow_delete | 0.475 | 1.0 | 1.0 | 1.0 |
| low_and_slow_sse_c | 1.0 | 1.0 | 1.0 | 1.0 |
| mass_delete | 1.0 | 1.0 | 1.0 | 1.0 |
| recon_probe | 1.0 | 1.0 | 1.0 | 1.0 |
| sse_c_overwrite | 1.0 | 1.0 | 1.0 | 1.0 |
| sub_baseline_copy | 0.275 | 1.0 | 1.0 | 1.0 |
| sub_baseline_delete | 0.225 | 1.0 | 1.0 | 1.0 |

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
| sub_baseline_copy | 1.0 | 1.0 |
| sub_baseline_delete | 1.0 | 1.0 |

### REAL labels (294 attack windows of 294)

| model | precision | recall | fpr | flagged |
|---|---|---|---|---|
| stage1 only (iforest) alert | 0.0 | 0.0 | 0.0 | 0 |
| rules only | 0.0 | 0.0 | 0.0 | 0 |
| lof | 0.0 | 0.0 | 0.0 | 0 |
| ocsvm | 1.0 | 0.694 | 0.0 | 204 |
| maxz | 0.0 | 0.0 | 0.0 | 0 |
| stage2-logistic alert | 1.0 | 0.466 | 0.0 | 137 |
| two-stage (logistic) Risk Decision | 1.0 | 0.466 | 0.0 | 137 |
| stage2-forest alert | 1.0 | 0.095 | 0.0 | 28 |
| two-stage (forest) Risk Decision | 1.0 | 0.095 | 0.0 | 28 |
