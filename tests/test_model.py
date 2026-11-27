"""模型操作语义与事务回滚的单元测试。"""
import unittest

from handlecompart.model import ModelError, apply_transaction, load_model


def make_data(txn_ops, **overrides):
    data = {
        "rights": ["read", "write"],
        "objects": ["docA"],
        "compartments": ["c1", "c2"],
        "processes": [
            {"name": "p1", "compartment": "c1"},
            {"name": "p2", "compartment": "c2"},
        ],
        "open_rules": [
            {"process": "p1", "object": "docA",
             "rights": ["read", "write"], "transferable": True},
            {"process": "p2", "object": "docA", "rights": ["read"]},
        ],
        "interval_permits": [
            {"id": "pm1", "from_compartment": "c1", "to_compartment": "c2",
             "object": "docA", "rights": ["read"],
             "first_transaction": "t1", "last_transaction": "t2"},
        ],
        "transactions": [{"id": tid, "operations": ops}
                         for tid, ops in txn_ops],
    }
    data.update(overrides)
    return data


def commit(model, state, tid):
    return apply_transaction(model, state, model.txn_by_id[tid])


def commit_all(model, tids):
    state = model.initial_state()
    for tid in tids:
        state = commit(model, state, tid)
        assert state is not None, f"{tid} 应能提交"
    return state


OPEN_P1 = {"op": "open", "process": "p1", "object": "docA",
           "rights": ["read", "write"], "transferable": True, "handle": "h1"}


class OpenTests(unittest.TestCase):
    def test_open_requires_rule(self):
        model = load_model(make_data([
            ("t1", [{"op": "open", "process": "p2", "object": "docA",
                     "rights": ["write"], "handle": "h1"}]),
            ("t2", []), ("t3", []),
        ]))
        st = model.initial_state()
        self.assertIsNone(commit(model, st, "t1"))
        self.assertEqual(st.handles, {})  # 原状态未被污染

    def test_open_creates_fresh_provenance(self):
        model = load_model(make_data([
            ("t1", [{"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"},
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h2"}]),
            ("t2", []), ("t3", []),
        ]))
        st = commit_all(model, ["t1"])
        self.assertEqual(st.handles["h1"].provenance, "h1")
        self.assertEqual(st.handles["h2"].provenance, "h2")

    def test_rollback_is_atomic(self):
        # 第一个操作合法、第二个非法：整批回滚，h1 不得残留
        model = load_model(make_data([
            ("t1", [OPEN_P1,
                    {"op": "copy", "process": "p1", "handle": "ghost",
                     "new_handle": "h2"}]),
            ("t2", []), ("t3", []),
        ]))
        st = model.initial_state()
        self.assertIsNone(commit(model, st, "t1"))
        self.assertEqual(st.handles, {})


class CopyTests(unittest.TestCase):
    def test_copy_preserves_provenance_and_narrows(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1,
                    {"op": "copy", "process": "p1", "handle": "h1",
                     "rights": ["read"], "new_handle": "h2"}]),
            ("t2", []), ("t3", []),
        ]))
        st = commit_all(model, ["t1"])
        self.assertEqual(st.handles["h2"].provenance, "h1")
        self.assertEqual(st.handles["h2"].rights, frozenset({"read"}))

    def test_copy_cannot_widen_rights(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1]),
            ("t2", [{"op": "copy", "process": "p1", "handle": "h1",
                     "rights": ["read", "write"], "new_handle": "h2"},
                    # 先窄后宽：h3 源权利只有 read
                    {"op": "copy", "process": "p1", "handle": "h1",
                     "rights": ["read"], "new_handle": "h3"}]),
            ("t3", [{"op": "copy", "process": "p1", "handle": "h3",
                     "rights": ["read", "write"], "new_handle": "h4"}]),
        ]))
        st = commit_all(model, ["t1", "t2"])
        self.assertIsNone(commit(model, st, "t3"))


class PassTests(unittest.TestCase):
    def _model(self, pass_txn="t2", pass_rights=("read",), extra=None):
        ops = {"op": "pass", "process": "p1", "handle": "h1",
               "to_process": "p2", "rights": list(pass_rights),
               "new_handle": "h2"}
        if extra:
            ops.update(extra)
        txns = [("t1", [OPEN_P1]), ("t2", []), ("t3", [])]
        slot = {"t1": 0, "t2": 1, "t3": 2}[pass_txn]
        txns[slot] = (txns[slot][0], txns[slot][1] + [ops])
        return load_model(make_data(txns))

    def test_pass_keeps_provenance_and_narrows(self):
        model = self._model()
        st = commit_all(model, ["t1", "t2"])
        h2 = st.handles["h2"]
        self.assertEqual(h2.provenance, "h1")       # 传递不改变来源
        self.assertEqual(h2.owner, "p2")
        self.assertEqual(h2.rights, frozenset({"read"}))
        self.assertIn("h1", st.handles)             # 发送方保留句柄

    def test_pass_requires_permit_rights(self):
        model = self._model(pass_rights=("read", "write"))
        st = commit_all(model, ["t1"])
        self.assertIsNone(commit(model, st, "t2"))  # 许可只授权 read

    def test_pass_requires_interval(self):
        model = self._model(pass_txn="t3")          # 许可区间是 t1..t2
        st = commit_all(model, ["t1"])
        self.assertIsNone(commit(model, st, "t3"))

    def test_pass_requires_transferable_bit(self):
        model = load_model(make_data([
            ("t1", [{"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"}]),  # 非可转授
            ("t2", [{"op": "pass", "process": "p1", "handle": "h1",
                     "to_process": "p2", "new_handle": "h2"}]),
            ("t3", []),
        ]))
        st = commit_all(model, ["t1"])
        self.assertIsNone(commit(model, st, "t2"))


class RevokeTests(unittest.TestCase):
    def test_revoke_kills_all_copies_but_not_other_provenances(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1,
                    {"op": "copy", "process": "p1", "handle": "h1",
                     "new_handle": "h1c"},
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h9"}]),
            ("t2", [{"op": "pass", "process": "p1", "handle": "h1",
                     "to_process": "p2", "rights": ["read"],
                     "new_handle": "h2"}]),
            ("t3", [{"op": "revoke", "process": "p1", "provenance": "h1"}]),
        ]))
        st = commit_all(model, ["t1", "t2", "t3"])
        # 来源 h1 的全部副本（含已跨区传递的 h2）失效
        self.assertEqual(set(st.handles), {"h9"})
        # 同一对象的其他来源保持有效
        self.assertEqual(st.handles["h9"].provenance, "h9")

    def test_revoke_requires_live_handle_of_provenance(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1]),
            ("t2", [{"op": "revoke", "process": "p2", "provenance": "h1"}]),
            ("t3", []),
        ]))
        st = commit_all(model, ["t1"])
        self.assertIsNone(commit(model, st, "t2"))  # p2 不持有该来源


class ExitRebuildTests(unittest.TestCase):
    def test_exit_rebuild_cycle(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1]),
            ("t2", [{"op": "exit", "process": "p1"}]),
            ("t3", [{"op": "rebuild", "process": "p1"},
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h2"}]),
        ]))
        st = commit_all(model, ["t1", "t2", "t3"])
        self.assertEqual(st.generation["p1"], 2)      # 世代递增
        self.assertTrue(st.alive["p1"])
        # 回收后同名重建不继承任何句柄：h1 已随 exit 回收
        self.assertEqual(set(st.handles), {"h2"})

    def test_ops_on_dead_process_are_illegal(self):
        model = load_model(make_data([
            ("t1", [OPEN_P1]),
            ("t2", [{"op": "exit", "process": "p1"}]),
            ("t3", [{"op": "copy", "process": "p1", "handle": "h1",
                     "new_handle": "h2"}]),
        ]))
        st = commit_all(model, ["t1", "t2"])
        self.assertIsNone(commit(model, st, "t3"))

    def test_rebuild_requires_dead_process(self):
        model = load_model(make_data([
            ("t1", [{"op": "rebuild", "process": "p1"}]),  # 初始即存活
            ("t2", []), ("t3", []),
        ]))
        st = model.initial_state()
        self.assertIsNone(commit(model, st, "t1"))


class ValidationTests(unittest.TestCase):
    def test_duplicate_handle_id_rejected(self):
        with self.assertRaises(ModelError):
            load_model(make_data([
                ("t1", [OPEN_P1]),
                ("t2", [dict(OPEN_P1)]),  # 重复使用 h1
                ("t3", []),
            ]))

    def test_undeclared_object_rejected(self):
        with self.assertRaises(ModelError):
            load_model(make_data(
                [("t1", []), ("t2", []), ("t3", [])],
                objects=["docA"],
                constraints=[{"id": "c", "compartment": "c1",
                              "object": "docB", "rights": ["read"]}],
            ))

    def test_limits_enforced(self):
        many = [("t%d" % i, []) for i in range(19)]
        with self.assertRaises(ModelError):
            load_model(make_data(many))

    def test_bad_constraint_mode_rejected(self):
        with self.assertRaises(ModelError):
            load_model(make_data(
                [("t1", []), ("t2", []), ("t3", [])],
                constraints=[{"id": "c", "compartment": "c1",
                              "object": "docA", "rights": ["read"],
                              "mode": "sometimes"}],
            ))


if __name__ == "__main__":
    unittest.main()
