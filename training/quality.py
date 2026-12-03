"""OFFLINE ONLY. What can this dataset honestly teach? Checked before training, stored in the manifest."""
import numpy as np
from sentinel_core import contract as C
from training.simulator import simulate

MIN_FIT, MIN_STABLE, MIN_DAYS = 50, 2000, 14
OBJECT = ("get_count", "put_count", "delete_count")


def audit(items, stats=None, role="normal"):
    """items: window DataFrame. role 'attack' = every window is an attack, so there is nothing normal to learn."""
    ben = items[items.label == 0] if role == "normal" else items.iloc[0:0]
    q = {"role": role, **(stats or {}), "windows": int(len(items)), "benign": int(len(ben)),
         "attack": int((items.label == 1).sum()) if role == "normal" else int(len(items)),
         "principals": int(items.principal.nunique()),
         "ptypes": {str(k): int(v) for k, v in items.ptype.value_counts().items()},
         "active_days": int((items.window_start // 86400).nunique()),
         "weekdays": int((((items.window_start // 86400) + 3) % 7).nunique()),
         "counters": {c: int(items[c].sum()) for c in C.COUNTERS},
         "anonymous_benign_windows": int((ben.ptype == "anonymous").sum())}
    why = []
    q["blind_to"] = [c for c in OBJECT if len(ben) == 0 or ben[c].sum() == 0]
    q["simulation_valid"] = False
    if len(ben) >= MIN_FIT:
        # share of simulated attack windows using a counter that is NEVER non-zero in the normal data
        aug, _ = simulate(ben.to_dict("records"), seed=999, episodes_per_scenario=6)
        a = [i for i in aug if i["label"] == 1]
        dead = [c for c in C.COUNTERS if ben[c].sum() == 0 and c != "sse_c_count"]
        q["trivially_separable"] = round(float(np.mean([any(i[c] > 0 for c in dead) for i in a])), 3) if a else 1.0
        q["simulation_valid"] = q["trivially_separable"] < 0.5
    if role == "attack":
        why.append("attack-only data: there is no normal behaviour in it to learn")
    if len(items) < MIN_FIT:
        why.append(f"only {len(items)} windows (a model needs at least {MIN_FIT})")
    elif role == "normal" and len(ben) < MIN_STABLE:
        why.append(f"only {len(ben)} normal windows (want {MIN_STABLE}+ for stable thresholds)")
    if role == "normal":
        if q["active_days"] < MIN_DAYS:
            why.append(f"only {q['active_days']} active days (want {MIN_DAYS}+)")
        if q["weekdays"] < 7:
            why.append(f"only {q['weekdays']} of 7 weekdays seen")
        if q["blind_to"]:
            why.append("normal data never contains " + ", ".join(q["blind_to"]) + " (S3 data events off?)")
        if len(ben) >= MIN_FIT and not q["simulation_valid"]:
            why.append("simulated attacks are trivially separable here: stage 2 and simulated scores are meaningless")
    q["reasons"] = why
    q["fittable"] = len(items) >= MIN_FIT
    q["verdict"] = ("READY" if not why else "ATTACK_ONLY" if role == "attack"
                    else "EXPERIMENTAL" if q["fittable"] else "TOO_SMALL")
    return q
