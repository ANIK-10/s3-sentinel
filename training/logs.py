"""OFFLINE ONLY. Load CloudTrail S3 events from any export shape (json / Records / jsonl / gz / folders)."""
import glob, gzip, json, os, sys, zipfile
from typing import Iterable, Optional
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel_core.events import normalize_event
from training.adapters import adapt, from_access_log, from_csv

EXTS = (".json", ".jsonl", ".ndjson", ".log", ".gz", ".csv", ".zip", ".txt")
MAX_MEMBER = 2 * 1024 ** 3          # refuse absurd zip members (decompression bomb)


def _expand(paths):
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    out = []
    for p in map(str, paths):
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                out += [os.path.join(root, f) for f in sorted(files) if f.lower().endswith(EXTS)]
        elif glob.has_magic(p):
            out += sorted(glob.glob(p, recursive=True))
        elif os.path.isfile(p):
            out.append(p)
        else:
            raise FileNotFoundError(p)
    if not out:
        raise FileNotFoundError(f"no log files found in {paths}")
    return out


def _flatten(o) -> Iterable[dict]:
    if isinstance(o, dict):
        if isinstance(o.get("Records"), list):
            for r in o["Records"]:
                yield from _flatten(r)
        else:
            r = adapt(o)
            if r:
                yield r
    elif isinstance(o, list):
        for r in o:
            yield from _flatten(r)


def _parse(text, name, bad):
    if name.lower().removesuffix(".gz").endswith(".csv"):
        yield from from_csv(text)
        return
    try:
        objs = [json.loads(text)]
    except json.JSONDecodeError:
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                r = from_access_log(line)
                if r:
                    yield r
                else:
                    bad.append(name)
                continue
            yield from _flatten(o)
        return
    for o in objs:
        yield from _flatten(o)


def _read(path, bad=None):
    bad = [] if bad is None else bad
    low = path.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(path) as z:             # read in memory, never extracted to disk
            for i in z.infolist():
                n = i.filename.lower()
                if i.is_dir() or not n.endswith(EXTS) or n.endswith(".zip"):
                    continue
                if i.file_size > MAX_MEMBER:
                    raise ValueError(f"{i.filename} in {path} is too large")
                b = z.read(i)
                if n.endswith(".gz"):
                    b = gzip.decompress(b)
                yield from _parse(b.decode("utf-8-sig", "replace"), i.filename, bad)
        return
    with (gzip.open if low.endswith(".gz") else open)(path, "rt", encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    yield from _parse(text, path, bad)


def load_events(paths, label_field: Optional[str] = None, attack_field: Optional[str] = None, dedupe: bool = True,
                stats: Optional[dict] = None) -> pd.DataFrame:
    """dedupe: CloudTrail may deliver an event twice (and exports overlap); identical events are counted once.
    stats: optional dict that receives records / s3_events / duplicates / unreadable_lines / bad_records."""
    rows, seen, bad = [], set(), []
    n = dup = err = 0
    for p in _expand(paths):
        for rec in _read(p, bad):
            n += 1
            try:
                ev = normalize_event(rec)        # SAME function the Behaviour Detector Lambda uses
            except (ValueError, TypeError, AttributeError):
                err += 1
                continue
            if ev:
                if dedupe and rec.get("eventID"):
                    k = (rec["eventID"], rec.get("requestID"), rec.get("eventName"), ev["ts"], ev["principal"])
                    if k in seen:
                        dup += 1
                        continue
                    seen.add(k)
                v = rec.get(label_field) if label_field else None
                if isinstance(v, str):           # CSV labels: bool("False") would be True
                    v = v.strip().lower() in ("1", "true", "yes", "attack", "malicious")
                ev["label"] = bool(v) if label_field and label_field in rec else None
                ev["attack_name"] = rec.get(attack_field) if attack_field else None
                rows.append(ev)
    if stats is not None:
        stats.update(records=n, s3_events=len(rows), duplicates=dup, unreadable_lines=len(bad), bad_records=err)
    if not rows:
        raise ValueError("no S3 events found (S3 DATA events must be enabled in the trail)")
    return pd.DataFrame(rows).sort_values("ts", kind="stable").reset_index(drop=True)
