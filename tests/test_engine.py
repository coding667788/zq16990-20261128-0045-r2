"""审计引擎测试：重排、最短证据、补丁与禁止制造无解规避。"""
import json
import unittest
from pathlib import Path

from handlecompart.engine import Auditor, find_min_patch
from handlecompart.model import load_model

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def load_sample(name):
    with open(SAMPLES / name, encoding="utf-8") as fh:
        return load_model(json.load(fh))


class SampleAuditTests(unittest.TestCase):
    def test_reorder_violation_shortest_prefix_and_tiebreak(self):
        model = load_sample("reorder_violation.json")
        res = Auditor(model).find_violations()
        self.assertIsNotNone(res)
        prefix, provs = res["no-rw-in-viewer"]
        # 长度 2 的违反前缀有 (t1,t2) 与 (t2,t1)，按事务 ID 序列取最小
        self.assertEqual(prefix, ("t1", "t2"))
        self.assertEqual(provs, ("h1", "h2"))

    def test_pass_permit_violation_provenance(self):
        model = load_sample("pass_permit.json")
        res = Auditor(model).find_violations()
        prefix, provs = res["viewer-no-print"]
        self.assertEqual(prefix, ("t1", "t2"))
        # copy/pass 保留来源：来源仍是 h1
        self.assertEqual(provs, ("h1",))

    def test_rebuild_sample_is_clean(self):
        model = load_sample("rebuild.json")
        res = Auditor(model).find_violations()
        self.assertEqual(res, {})


class ExtendabilityTests(unittest.TestCase):
    def _model(self):
        # t3 依赖 t1 的句柄，t2 会回收该句柄：唯一合法完整排列是 t1,t3,t2
        data = {
            "rights": ["read"],
            "objects": ["docA"],
            "compartments": ["c1"],
            "processes": [{"name": "p1", "compartment": "c1"}],
            "open_rules": [{"process": "p1", "object": "docA",
                            "rights": ["read"]}],
            "transactions": [
                {"id": "t1", "operations": [
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"}]},
                {"id": "t2", "operations": [{"op": "exit", "process": "p1"}]},
                {"id": "t3", "operations": [
                    {"op": "copy", "process": "p1", "handle": "h1",
                     "new_handle": "h2"}]},
            ],
            "constraints": [{"id": "c", "compartment": "c1", "object": "docA",
                             "rights": ["read"], "mode": "any"}],
        }
        return load_model(data)

    def test_prefix_must_extend_to_valid_complete_ordering(self):
        model = self._model()
        auditor = Auditor(model)
        st = model.initial_state()
        # 前缀 (t2,) 本身能提交，但之后 t1/t3 都无法提交 → 不可延伸
        st2 = auditor._commit(st, "t2")
        self.assertIsNotNone(st2)
        self.assertFalse(auditor.extendable(st2, frozenset({"t2"})))
        # 整体存在合法完整排列
        self.assertTrue(auditor.extendable(st, frozenset()))

    def test_no_valid_ordering_when_transaction_never_commits(self):
        data = {
            "rights": ["read"],
            "objects": ["docA"],
            "compartments": ["c1"],
            "processes": [{"name": "p1", "compartment": "c1"}],
            "open_rules": [],
            "transactions": [
                {"id": "t1", "operations": [
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"}]},
            ],
            "constraints": [],
        }
        model = load_model(data)
        # 无打开规则 → t1 永远无法提交 → 无合法完整排列
        self.assertIsNone(Auditor(model).find_violations())


class PatchTests(unittest.TestCase):
    def test_min_cost_patch_on_sample(self):
        model = load_sample("reorder_violation.json")
        sol = find_min_patch(model)
        self.assertTrue(sol["solvable"])
        self.assertEqual(sol["cost"], 2)
        self.assertEqual(sol["edges"], ["e1"])
        # 补丁后无违反且仍存在合法完整排列
        by_id = {e.id: e for e in model.candidate_edges}
        extra = [(by_id[i].before, by_id[i].after) for i in sol["edges"]]
        self.assertEqual(Auditor(model, extra).find_violations(), {})

    def test_patch_cannot_evasion_by_unsolvable(self):
        # 唯一“能消除违反”的候选子集都会制造无解（成环或使 t3 永远无法
        # 提交），必须被拒绝 → 整体不可解
        data = {
            "rights": ["read", "write"],
            "objects": ["docA"],
            "compartments": ["c1"],
            "processes": [{"name": "p1", "compartment": "c1"}],
            "open_rules": [
                {"process": "p1", "object": "docA", "rights": ["read"]},
                {"process": "p1", "object": "docA", "rights": ["write"]},
            ],
            "transactions": [
                {"id": "t1", "operations": [
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"}]},
                {"id": "t2", "operations": [
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["write"], "handle": "h2"}]},
                {"id": "t3", "operations": [
                    {"op": "revoke", "process": "p1", "provenance": "h1"}]},
            ],
            "constraints": [{"id": "c", "compartment": "c1", "object": "docA",
                             "rights": ["read", "write"], "mode": "aggregate"}],
            "candidate_edges": [
                {"id": "e1", "before": "t1", "after": "t2", "cost": 0},
                {"id": "e2", "before": "t2", "after": "t1", "cost": 0},
                {"id": "e3", "before": "t3", "after": "t1", "cost": 0},
            ],
        }
        model = load_model(data)
        # 基准确实存在违反（排列 t1,t2,t3 中 t2 提交后两来源同活）
        self.assertIn("c", Auditor(model).find_violations())
        sol = find_min_patch(model)
        self.assertFalse(sol["solvable"])

    def test_clean_input_needs_empty_patch(self):
        model = load_sample("rebuild.json")
        sol = find_min_patch(model)
        self.assertEqual(sol, {"solvable": True, "cost": 0, "edges": []})


if __name__ == "__main__":
    unittest.main()
