"""Storage adapters for the ML Scoring Lambda. DEFAULT SCHEMA (adapt DynamoStore if your table differs):
  table: PK principal (S), SK window_start (N, epoch seconds); GSI 'by_window': PK win (S 'W#<epoch>'), SK principal
  attributes written by the existing Lambda: see sentinel_core.contract. The ML Lambda adds ml_* attributes."""
from decimal import Decimal
from sentinel_core import contract as C
from sentinel_core.where import bucket_id


def from_dynamo(raw: dict) -> dict:
    it = {}
    for k, v in raw.items():
        if isinstance(v, Decimal):
            v = int(v) if v == v.to_integral_value() else float(v)
        it[k] = v
    it["unique_keys"] = len(it.pop("keys", ()) or ())
    b = it.pop("buckets", ()) or ()
    it["unique_buckets"] = len(b)
    it["bkts"] = sorted(bucket_id(x) for x in b)                       # contract 1.4: where, hashed
    it["places"] = sorted(it.get("places") or ())
    it["flags"] = sorted(it.get("flags") or ())
    it["window_start"] = int(it["window_start"])
    return it


class DynamoStore:
    def __init__(self, table, index="by_window"):
        self.t, self.index = table, index

    def _query(self, **kw):
        items, start = [], None
        while True:
            r = self.t.query(**kw, **({"ExclusiveStartKey": start} if start else {}))
            items += r["Items"]
            start = r.get("LastEvaluatedKey")
            if not start:
                return [from_dynamo(i) for i in items]

    def items_in_window(self, ws):
        from boto3.dynamodb.conditions import Key
        return self._query(IndexName=self.index, KeyConditionExpression=Key("win").eq(f"W#{ws}"))

    def history(self, principal, start_ts, end_ts):
        from boto3.dynamodb.conditions import Key
        return self._query(KeyConditionExpression=Key("principal").eq(principal) &
                           Key("window_start").between(int(start_ts), int(end_ts)))

    def save_result(self, item, res):
        self.t.update_item(
            Key={"principal": item["principal"], "window_start": item["window_start"]},
            UpdateExpression="SET ml_scored = :one, ml_score = :s, ml_alert = :a, ml_risk = :r, "
                             "ml_alerted = :al, ml_model = :m" + (", ml_s2 = :p" if res.get("s2_prob") is not None else ""),
            ExpressionAttributeValues={":one": 1, ":s": Decimal(str(round(res["score"], 6))),
                                       ":a": int(res["ml_alert"]), ":r": res["risk"],
                                       ":al": int(res["alerted"]), ":m": res["model_version"],
                                       **({":p": Decimal(str(round(res["s2_prob"], 6)))} if res.get("s2_prob") is not None else {})})


class LocalStore:
    """In-memory store with the same interface (replays, tests)."""
    def __init__(self, items=()):
        self.items = {(i["principal"], int(i["window_start"])): dict(i) for i in items}

    def items_in_window(self, ws):
        return [dict(v) for (p, w), v in self.items.items() if w == ws]

    def history(self, principal, start_ts, end_ts):
        return [dict(v) for (p, w), v in self.items.items() if p == principal and start_ts <= w <= end_ts]

    def save_result(self, item, res):
        self.items[(item["principal"], int(item["window_start"]))].update(
            ml_scored=1, ml_score=res["score"], ml_alert=int(res["ml_alert"]), ml_risk=res["risk"],
            ml_alerted=int(res["alerted"]), ml_model=res["model_version"])
