"""Model artifact = model.npz (arrays only, allow_pickle=False) + manifest.json. No pickle/joblib in production."""
import hashlib
import io
import json
import numpy as np
from .iforest import Forest
from .stage2 import Stage2, PREFIX
from .baselines import Baselines
from . import contract as C


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Artifact:
    def __init__(self, manifest: dict, forest: Forest, stage2: Stage2 = None):
        self.m, self.forest, self.stage2 = manifest, forest, stage2
        self.baselines = Baselines(manifest["baselines"])
        self.version = manifest["model_version"]
        # the artifact's OWN feature list: an older model keeps getting the vector it was trained on
        self.feats = list(manifest.get("features") or C.FEATURES)
        # how much history the features need: the last-hour features look back 60 minutes
        self.horizon_minutes = C.HOUR_MINUTES if set(self.feats) & set(C.H1 + C.MATTER + C.WHERE) else max(C.CONTEXT_MINUTES)

    @classmethod
    def from_arrays(cls, manifest: dict, arrays: dict):
        """Build from the arrays dict (stage 1 arrays + optional 's2_*' stage-2 arrays)."""
        s1 = {k: v for k, v in arrays.items() if not k.startswith(PREFIX)}
        s2 = Stage2(arrays, manifest["stage2"]["kind"]) if manifest.get("stage2") else None
        return cls(manifest, Forest(s1), s2)

    def budget(self, stage):
        """Recommended alert budget (% of normal windows) of 'if' (stage 1) or 's2'; older models: 1%."""
        return float((self.m.get("budgets") or {}).get(stage, 1.0))

    def s2_threshold(self, budget_pct: float) -> float:
        key = f"{float(budget_pct):g}"
        t = self.m["stage2"]["thresholds"]
        if key not in t:
            raise ValueError(f"budget {budget_pct}% not in {sorted(t, key=float)}")
        return float(t[key])

    def threshold(self, budget_pct: float) -> float:
        key = f"{float(budget_pct):g}"
        t = self.m["thresholds"]
        if key not in t:
            raise ValueError(f"budget {budget_pct}% not in {sorted(t, key=float)}")
        return float(t[key])


def write_artifact(out_dir, arrays: dict, manifest: dict) -> str:
    import os
    os.makedirs(out_dir, exist_ok=True)
    buf = io.BytesIO()
    np.savez_compressed(buf, **arrays)
    npz = buf.getvalue()
    manifest = dict(manifest, model_sha256=sha256(npz))
    mbytes = json.dumps(manifest, indent=1, sort_keys=True).encode()
    open(f"{out_dir}/model.npz", "wb").write(npz)
    open(f"{out_dir}/manifest.json", "wb").write(mbytes)
    return sha256(mbytes)          # pin this value in the Lambda (EXPECTED_MANIFEST_SHA256)


def load_artifact(manifest_bytes: bytes, npz_bytes: bytes, expected_manifest_sha256: str = None) -> Artifact:
    if expected_manifest_sha256 and sha256(manifest_bytes) != expected_manifest_sha256:
        raise ValueError("manifest hash does not match the pinned value - refusing to load")
    m = json.loads(manifest_bytes)
    if m.get("model_sha256") != sha256(npz_bytes):
        raise ValueError("model.npz hash does not match manifest - refusing to load")
    major = lambda v: str(v or "").split(".")[0]
    if major(m.get("contract_version")) != major(C.CONTRACT_VERSION):
        raise ValueError(f"feature contract {m.get('contract_version')} is incompatible with "
                         f"{C.CONTRACT_VERSION} (different major version) - retrain")
    feats = m.get("features")
    if not isinstance(feats, list) or not feats:
        raise ValueError("manifest does not declare its feature list - retrain")
    unknown = [f for f in feats if f not in C.KNOWN_FEATURES]
    if unknown:                      # a NEWER model on an OLDER Lambda: fail loudly, never score on a wrong vector
        raise ValueError(f"model needs features this build cannot compute: {unknown} - redeploy the Lambda")
    with np.load(io.BytesIO(npz_bytes), allow_pickle=False) as z:
        arrays = {k: z[k] for k in z.files}
    return Artifact.from_arrays(m, arrays)
