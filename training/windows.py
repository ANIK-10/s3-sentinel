"""OFFLINE ONLY. Normalised events -> (principal, 1-minute window) items with the same counters the Lambda stores."""
import pandas as pd
from sentinel_core import contract as C
from sentinel_core.where import bucket_id


def build_items(ev: pd.DataFrame, ignore_service_labels: bool = True) -> pd.DataFrame:
    ev = ev.copy()
    ev["window_start"] = ev.ts - ev.ts % C.WINDOW_SECONDS
    lab = ev.label.fillna(False).astype(bool)
    ev["is_attack"] = lab & ~((ev.ptype == "service") & ignore_service_labels)
    keys = ["principal", "window_start"]
    agg = {c: (c, "sum") for c in C.COUNTERS}
    g = ev.groupby(keys, sort=True)
    w = g.agg(ptype=("ptype", "first"), first_ts=("ts", "min"), last_ts=("ts", "max"),
              unique_buckets=("bucket", "nunique"), n_attack_records=("is_attack", "sum"), **agg)
    w["unique_keys"] = ev[keys + ["keys"]].explode("keys").groupby(keys)["keys"].nunique()
    if "flags" in ev:
        fl = ev[keys + ["flags"]].explode("flags").dropna(subset=["flags"]).groupby(keys)["flags"].agg(lambda s: sorted(set(s)))
        w["flags"] = [x if isinstance(x, list) else [] for x in fl.reindex(w.index)]
    w["unique_keys"] = w.unique_keys.fillna(0).astype(int)
    # contract 1.4: which folders and buckets (hashed), as the Lambda reads them from the item
    sets = lambda s: sorted(set(s))
    if "places" in ev:
        pl = ev[keys + ["places"]].explode("places").dropna(subset=["places"]).groupby(keys)["places"].agg(sets)
        w["places"] = [x[:C.PLACES_CAP] if isinstance(x, list) else [] for x in pl.reindex(w.index)]
    bk = ev[keys + ["bucket"]].dropna(subset=["bucket"]).groupby(keys)["bucket"].agg(lambda s: sorted({bucket_id(b) for b in s}))
    w["bkts"] = [x[:C.UNIQUE_BUCKETS_CAP] if isinstance(x, list) else [] for x in bk.reindex(w.index)]
    if ev.attack_name.notna().any():
        w["attack_name"] = ev[ev.is_attack].groupby(keys).attack_name.agg(lambda s: s.mode().iloc[0])
        w["attack_name"] = w.attack_name.fillna("")
    else:
        w["attack_name"] = ""
    w["label"] = (w.n_attack_records > 0).astype(int)
    return w.reset_index().sort_values(["window_start", "principal"]).reset_index(drop=True)
