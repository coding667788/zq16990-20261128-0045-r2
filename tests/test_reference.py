"""主引擎与全排列参照实现的交叉校验（随机小规模模型）。"""
import json
import random
import unittest
from pathlib import Path

from handlecompart import reference
from handlecompart.engine import Auditor, find_min_patch
from handlecompart.model import load_model

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

RIGHTS = ["r", "w"]
OBJECTS = ["o1", "o2"]
PROCESSES = ["p1", "p2"]


def random_model_data(rng):
    open_rules = []
    for p in PROCESSES:
        for o in OBJECTS:
            if rng.random() < 0.7:
                open_rules.append({
                    "process": p, "object": o,
                    "rights": rng.sample(RIGHTS, rng.randint(1, 2)),
                    "transferable": rng.random() < 0.5,
                })
    n_txn = rng.randint(3, 6)
    txn_ids = ["t%d" % (i + 1) for i in range(n_txn)]
    txns = []
    pool = []   # 已声明的句柄 ID（未必存活，非法引用由回滚覆盖）
    hc = 0
    for tid in txn_ids:
        ops = []
        for _ in range(rng.randint(1, 2)):
            kind = rng.choice(["open", "open", "copy", "pass",
                               "revoke", "exit", "rebuild"])
            p = rng.choice(PROCESSES)
            if kind == "open" or (kind in ("copy", "pass", "revoke")
                                  and not pool):
                hc += 1
                ops.append({"op": "open", "process": p,
                            "object": rng.choice(OBJECTS),
                            "rights": rng.sample(RIGHTS, rng.randint(1, 2)),
                            "transferable": rng.random() < 0.5,
                            "handle": "h%d" % hc})
                pool.append("h%d" % hc)
            elif kind == "copy":
                hc += 1
                ops.append({"op": "copy", "process": p,
                            "handle": rng.choice(pool),
                            "new_handle": "h%d" % hc})
                pool.append("h%d" % hc)
            elif kind == "pass":
                hc += 1
                ops.append({"op": "pass", "process": p,
                            "handle": rng.choice(pool),
                            "to_process": rng.choice(PROCESSES),
                            "new_handle": "h%d" % hc})
                pool.append("h%d" % hc)
            elif kind == "revoke":
                ops.append({"op": "revoke", "process": p,
                            "provenance": rng.choice(pool)})
            elif kind == "exit":
                ops.append({"op": "exit", "process": p})
            else:
                ops.append({"op": "rebuild", "process": p})
        txns.append({"id": tid, "operations": ops})

    permits = []
    for k in range(rng.randint(0, 2)):
        i, j = sorted(rng.sample(range(n_txn), 2))
        permits.append({
            "id": "pm%d" % k,
            "from_compartment": rng.choice(["c1", "c2"]),
            "to_compartment": rng.choice(["c1", "c2"]),
            "object": rng.choice(OBJECTS),
            "rights": rng.sample(RIGHTS, rng.randint(1, 2)),
            "transferable": rng.random() < 0.5,
            "first_transaction": txn_ids[i],
            "last_transaction": txn_ids[j],
        })

    precedence = []
    for i in range(n_txn):
        for j in range(i + 1, n_txn):
            if rng.random() < 0.15:
                precedence.append([txn_ids[i], txn_ids[j]])

    constraints = []
    for k in range(rng.randint(1, 2)):
        constraints.append({
            "id": "c%d" % k,
            "compartment": rng.choice(["c1", "c2"]),
            "object": rng.choice([None, "o1", "o2"]),
            "rights": rng.sample(RIGHTS, rng.randint(1, 2)),
            "mode": rng.choice(["aggregate", "any"]),
        })

    candidate_edges = []
    for k in range(rng.randint(0, 4)):
        a, b = rng.sample(txn_ids, 2)
        candidate_edges.append({"id": "e%d" % k, "before": a, "after": b,
                                "cost": rng.randint(0, 3)})

    return {
        "rights": RIGHTS,
        "objects": OBJECTS,
        "compartments": ["c1", "c2"],
        "processes": [{"name": "p1", "compartment": "c1"},
                      {"name": "p2", "compartment": "c2"}],
        "open_rules": open_rules,
        "interval_permits": permits,
        "transactions": txns,
        "precedence": precedence,
        "constraints": constraints,
        "candidate_edges": candidate_edges,
    }


class CrossCheckTests(unittest.TestCase):
    def test_samples_agree_with_reference(self):
        for name in ("reorder_violation.json", "pass_permit.json",
                     "rebuild.json"):
            with open(SAMPLES / name, encoding="utf-8") as fh:
                model = load_model(json.load(fh))
            self.assertEqual(Auditor(model).find_violations(),
                             reference.brute_force_audit(model),
                             msg=name)
            self.assertEqual(find_min_patch(model),
                             reference.brute_force_min_patch(model),
                             msg=name)

    def test_random_models_agree_with_reference(self):
        for seed in range(40):
            rng = random.Random(seed)
            model = load_model(random_model_data(rng))
            eng = Auditor(model).find_violations()
            ref = reference.brute_force_audit(model)
            self.assertEqual(eng, ref, msg=f"seed={seed} audit")
            self.assertEqual(find_min_patch(model),
                             reference.brute_force_min_patch(model),
                             msg=f"seed={seed} patch")


if __name__ == "__main__":
    unittest.main()
