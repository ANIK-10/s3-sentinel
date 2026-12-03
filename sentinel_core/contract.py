"""THE FEATURE CONTRACT: single source of truth for what is stored in DynamoDB and what the model sees.
Change anything here => bump CONTRACT_VERSION, retrain, redeploy both Lambdas."""
CONTRACT_VERSION = "1.4"
WINDOW_SECONDS = 60
CONTEXT_MINUTES = (5, 15)
UNIQUE_KEYS_CAP = 200          # DynamoDB set is capped; features apply the same cap in training and serving
UNIQUE_BUCKETS_CAP = 50
PLACES_CAP = 50               # folders per window (contract 1.4, sentinel_core/where.py)
TTL_SECONDS = 7 * 24 * 3600

# per-(principal, window) item attributes written by the existing Behaviour Detector Lambda
COUNTERS = ["total", "put_count", "get_count", "delete_count", "delete_version_count", "list_count",
            "recon_count", "admin_count", "sse_c_count", "denied_count",
            "head_count", "rekey_count", "bytes_out", "bytes_in",          # contract 1.3
            "qs_count"]                                                    # contract 1.4: requests made through presigned links
ITEM_OTHER = ["ptype", "win", "first_ts", "last_ts", "keys", "buckets", "places", "expires_at"]     # places: contract 1.4
PTYPES = ["anonymous", "iamuser", "assumedrole", "service", "root", "external"]

# AWS services that write logs into buckets. The caller is AWS itself, not a credential that can be stolen, so windows in which
# they only write (and check the bucket) are not scored. Reads, deletes or risky changes by them still are.
LOG_WRITERS = frozenset("service:" + s + ".amazonaws.com" for s in (
    "cloudtrail", "delivery.logs", "logging.s3", "config", "guardduty", "vpc-flow-logs", "elasticloadbalancing",
    "logdelivery.elasticloadbalancing", "cloudfront", "waf", "logs", "inspector2", "access-analyzer", "securityhub"))

OFF_HOURS = (7, 19)            # [start, end) UTC: activity outside this is flagged off-hours
HOUR_MIN_WINDOWS = 20          # a principal needs this many normal windows before its hour profile is trusted

CORE = ["log_total", "log_rate", "log_put", "log_get", "log_delete", "log_delete_version", "log_list",
        "log_recon", "log_unique_keys", "log_unique_buckets", "put_ratio", "get_ratio", "delete_ratio",
        "recon_ratio", "denied_ratio", "sse_c_ratio", "has_admin_calls"] + [f"is_{p}" for p in PTYPES]
CONTEXT = [f"log_{c}_t{N}" for N in CONTEXT_MINUTES for c in ("total", "put_count", "get_count", "delete_count")]
BASELINE = ["z_total", "z_put", "z_get", "z_delete", "own_baseline"]
# --- contract 1.1 additions (all derived from fields ALREADY stored; no DynamoDB/detector change) ---
TIME = ["hour_sin", "hour_cos", "dow_sin", "dow_cos", "is_off_hours", "is_weekend"]
SHAPE = ["key_diversity", "bucket_diversity", "log_denied"]
HIST = ["log_active_windows_t15", "own_hour_rarity"]

# --- contract 1.2: WHAT was done, relative to this principal's own habits and to the previous 15 minutes. Elapsed time
# and order only: nothing here reads the clock, the calendar or who the principal is. Same stored fields as before. ---
OPS = ["put_count", "get_count", "delete_count", "list_count", "recon_count", "admin_count", "denied_count"]
MIX = ["put_count", "get_count", "delete_count", "list_count", "recon_count"]
XCOLS = ["list_count", "recon_count", "unique_keys", "unique_buckets"]      # extra baselined columns (log1p, median/MAD)
HABIT = ["nov_" + o.split("_")[0] for o in OPS] + ["mix_shift", "mix_shift_vol"]
REL = ["z_list", "z_recon", "z_keys", "z_buckets"]
SEQ = ["seq_read_write", "seq_read_delete", "seq_look_then_act", "seq_admin_then_act", "pressure_t15"]
# --- contract 1.3: volume in bytes, metadata probing, re-encryption, and the last hour against this principal's usual hour ---
HOUR_MINUTES = 60
H1COLS = ["total", "get_count", "put_count", "delete_count", "unique_keys"]
H1 = ["h1_total", "h1_get", "h1_put", "h1_delete", "h1_keys", "h1_active"]
CHANGE = ["rekey_ratio", "flag_then_act", "flags_t15", "bytes_per_get"]
# more than this principal has EVER done in one minute (log units above its own 99th percentile)
TOPCOLS = ["total", "get_count", "put_count", "delete_count", "list_count", "recon_count", "head_count", "unique_keys", "bytes_out", "denied_count",
           "qs_count"]                                                    # last one: contract 1.4
TOP13 = ["top_total", "top_get", "top_put", "top_delete", "top_list", "top_recon", "top_head", "top_keys", "top_bytes", "top_denied"]
TOP = TOP13 + ["top_qs"]
# order of operations within 15 minutes, above what this principal normally does (its own 99th percentile)
OVER = ["over_read_write", "over_read_delete", "over_look_act", "over_act15"]
MATTER = ["log_h1_obj", "log_h1_keys", "log_h1_bytes"]       # how much was touched in the last hour, in absolute terms
IDENTITY = [f"is_{p}" for p in PTYPES] + ["own_baseline"]                   # who, not what
# --- contract 1.4: WHERE. Folders and buckets new to this principal (weighted by how much history it has) and cold for the whole account,
# and how much was read or deleted there in the last hour (sentinel_core/where.py) ---
WHERE = ["where_new", "where_cold", "where_new_b", "where_cold_b", "where_take_new_h1", "where_take_cold_h1"]

FEATURES = CORE + CONTEXT + BASELINE + TIME + SHAPE + HIST + HABIT + REL + SEQ + H1 + CHANGE + MATTER + TOP + OVER + WHERE
# What models are trained on: behaviour relative to the principal's own habits. No raw volume, identity, hour or date.
BEHAVIOUR = (["z_total", "z_put", "z_get", "z_delete"] + HABIT + REL + SEQ +
             ["sse_c_ratio", "denied_ratio", "put_ratio", "get_ratio", "delete_ratio", "recon_ratio"])
# What universal models (many accounts) are trained on: how far beyond its own habits a principal goes, and whether it matters in
# absolute terms. Style features (mix of operations, ratios, median-based deviations) were tested and made unseen users look guilty.
BEHAVIOUR13 = (["seq_admin_then_act", "sse_c_ratio"] + H1 + CHANGE + MATTER + TOP13 + OVER +
               ["log_total", "log_get", "log_put", "log_delete", "log_list", "log_recon", "log_unique_keys"])
# universal model v3: the same, plus where and presigned links (contract 1.4)
BEHAVIOUR14 = BEHAVIOUR13 + ["top_qs"] + WHERE
KNOWN_FEATURES = frozenset(FEATURES)      # a manifest may name any SUBSET of these (so v1.0 artifacts still load)
BCOLS = ["total", "put_count", "get_count", "delete_count"]     # baselined counters (log1p, median/MAD)

# feature -> raw item field, used only to write human-readable alert reasons
RAW_LABEL = {"log_put": "put_count", "log_get": "get_count", "log_delete": "delete_count", "log_total": "total",
             "log_recon": "recon_count", "log_delete_version": "delete_version_count", "log_list": "list_count",
             "log_unique_keys": "unique_keys", "log_unique_buckets": "unique_buckets", "sse_c_ratio": "sse_c_ratio",
             "delete_ratio": "delete_ratio", "put_ratio": "put_ratio", "get_ratio": "get_ratio",
             "recon_ratio": "recon_ratio", "log_denied": "denied_count",
             "key_diversity": "key_diversity", "bucket_diversity": "bucket_diversity",
             "z_total": "total", "z_put": "put_count", "z_get": "get_count", "z_delete": "delete_count",
             "z_list": "list_count", "z_recon": "recon_count", "z_keys": "unique_keys", "z_buckets": "unique_buckets"}
# features with no counter behind them: human-readable text for alert reasons
REASON_TEXT = {"is_off_hours": f"activity outside {OFF_HOURS[0]:02d}:00-{OFF_HOURS[1]:02d}:00 UTC",
               "is_weekend": "weekend activity",
               "own_hour_rarity": "unusual hour of day for this principal",
               "log_active_windows_t15": "unusually sustained activity over 15 min",
               "nov_put": "writes are unusual for this principal", "nov_get": "reads are unusual for this principal",
               "nov_delete": "deletes are unusual for this principal", "nov_list": "listing is unusual for this principal",
               "nov_recon": "bucket inspection is unusual for this principal",
               "nov_admin": "bucket configuration changes are unusual for this principal",
               "nov_denied": "denied requests are unusual for this principal",
               "rekey_ratio": "objects re-encrypted while being copied",
               "flag_then_act": "risky configuration change then data access within 15 min",
               "flags_t15": "risky configuration change within 15 min",
               "bytes_per_get": "unusually large downloads",
               "h1_total": "far more activity in the last hour than this principal's usual hour",
               "h1_get": "far more reads in the last hour than usual", "h1_put": "far more writes in the last hour than usual",
               "h1_delete": "far more deletes in the last hour than usual",
               "h1_keys": "far more distinct objects in the last hour than usual",
               "h1_active": "active for an unusually large part of the last hour",
               "log_h1_obj": "many objects touched in the last hour", "log_h1_keys": "many distinct objects touched in the last hour",
               "log_h1_bytes": "a lot of data read in the last hour",
               "over_read_write": "more reading followed by writing than this principal ever does",
               "over_read_delete": "more reading followed by deleting than this principal ever does",
               "over_look_act": "more looking around followed by action than this principal ever does",
               "over_act15": "more objects touched in 15 minutes than this principal ever does",
               "top_total": "busier than this principal has ever been", "top_get": "more reads than this principal has ever made",
               "top_put": "more writes than ever before", "top_delete": "more deletes than this principal has ever made",
               "top_list": "more listing than ever before", "top_recon": "more bucket inspection than ever before",
               "top_head": "more metadata requests than ever before", "top_keys": "more distinct objects than ever before",
               "top_qs": "more downloads through presigned links than this principal ever makes",
               "where_new": "folders this principal has never used", "where_cold": "folders nobody in the account has used",
               "where_new_b": "buckets this principal has never used", "where_cold_b": "buckets nobody in the account has used",
               "where_take_new_h1": "objects read or deleted in folders this principal has never used (last hour)",
               "where_take_cold_h1": "objects read or deleted in folders nobody in the account uses (last hour)",
               "top_bytes": "more data read than ever before", "top_denied": "more denied requests than ever before",
               "mix_shift": "different mix of operations than usual",
               "mix_shift_vol": "high volume of an unusual mix of operations",
               "seq_read_write": "read then write within 15 min", "seq_read_delete": "read then delete within 15 min",
               "seq_look_then_act": "listing/inspection then data access within 15 min",
               "seq_admin_then_act": "configuration change then writes/deletes within 15 min",
               "pressure_t15": "sustained above this principal's normal volume for 15 min"}
# a rule fires when a counter exceeds max(floor, largest value seen in the environment's normal data)
RULE_FLOORS = {"put_count": 25, "get_count": 25, "delete_count": 25, "recon_count": 25, "list_count": 25,
               "total": 50, "admin_count": 5, "delete_version_count": 10, "sse_c_count": 0}
THRESHOLD_BUDGETS = [0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0]   # % of normal windows allowed to alert
