"""Risk Decision: combine security rules + ML result (+ recent history) into one verdict."""
import numpy as np
from . import contract as C
from .control_plane import CRITICAL, FLAGS
from .features import raw_value

# Isolation Forest cannot extrapolate beyond what it saw in training, so these rules alert on their own.
CRITICAL_RULES = ("RULE sse_c_count", "RULE anonymous", "RULE risky change", "RULE new identity")
COLD = 5                 # fewer learned windows than this: a new identity
RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}


def is_log_delivery(item) -> bool:
    """An AWS service writing logs and nothing else."""
    return (item.get("principal") in C.LOG_WRITERS and not item.get("flags") and
            not any(float(item.get(c, 0) or 0) for c in ("get_count", "delete_count", "admin_count", "rekey_count", "sse_c_count")))


def rule_hits(item: dict, art) -> list:
    out = []
    learned = art.m.get("baselines", {}).get("n")                   # contract 1.3 models only
    new = art.m.get("personalised") and learned is not None and learned.get(item.get("principal"), 0) < COLD
    for c, lim in art.m["rule_limits"].items():
        if float(item.get(c, 0) or 0) > lim:
            # a new identity doing more than ANYONE in this account has ever done needs no model to be worth an alert
            out.append(f"RULE {'new identity: ' if new and c != 'total' else ''}{c}={float(item[c]):g} > limit {lim:g}")
    if item.get("ptype") == "anonymous" and not art.m["anonymous_ok"]:
        out.append("RULE anonymous access (never seen in this environment's normal data)")
    usual = art.m.get("flags_normal") or {}
    for k in sorted(item.get("flags") or ()):
        sev, text = FLAGS.get(k, ("notable", k))
        kind = "habitual" if item.get("principal") in usual.get(k, ()) else "risky" if sev == "critical" else "notable"
        out.append(f"RULE {kind} change: {text}")
    return out


def new_critical(item, hist, since):
    """Critical flags of this window that no already-alerted window of this principal since `since` has shown."""
    seen = {f for h in hist if h.get("ml_alerted") and h["window_start"] >= since for f in (h.get("flags") or ())}
    return {f for f in (item.get("flags") or ()) if f in CRITICAL} - seen


def ml_reasons(x, item, art, k=3) -> list:
    med, mad = np.array(art.m["feat_med"]), np.array(art.m["feat_mad"])
    z = np.abs((x - med) / (1.4826 * mad + 0.1))
    feats = getattr(art, "feats", None) or C.FEATURES
    out = []
    for i in np.argsort(-z):
        if i >= len(feats):
            continue
        f = feats[i]
        if f in C.RAW_LABEL:
            raw = C.RAW_LABEL[f]
            text = f"ML {raw}={raw_value(item, raw):.3g} (typical {art.m['raw_med'].get(raw, 0):.3g})"
        elif f in C.REASON_TEXT and x[i] > 0:
            text = f"ML {C.REASON_TEXT[f]}"
        else:
            continue
        if text not in out:                      # log_get and z_get describe the same counter
            out.append(text)
        if len(out) == k:
            break
    return out


def decide(ml_alert: bool, rules: list, prior_ml_alerts: int, include_rule_only: bool = False,
           models_agree: bool = False) -> dict:
    """prior_ml_alerts: how many of the previous 3 windows of this principal were ML alerts.
    models_agree: stage 1 (anomaly) AND stage 2 (attack likelihood) both alerted -> high even without a rule."""
    critical = any(r.startswith(CRITICAL_RULES) for r in rules)     # never rely on ML alone for these
    if ml_alert and (rules or prior_ml_alerts >= 2 or models_agree):
        risk = "high"
    elif ml_alert or critical:
        risk = "medium"
    elif rules:
        risk = "low"
    else:
        risk = "none"
    alert = risk in ("medium", "high") or (include_rule_only and risk == "low")
    return {"risk": risk, "alert": alert}
