"""审计引擎：在符合先后关系的合法事务排列上检查保护约束。

术语：
- 合法完整排列：符合先后关系、且每个事务都能成功提交的完整排列
  （任一操作非法会导致整批回滚，含回滚事务的排列不视为合法排列）。
- 检查点：初始状态与每次事务提交之后。
- 证据前缀：某合法完整排列的前缀；它本身必须能延伸为合法完整排列。

引擎按前缀长度做广度优先搜索，并按（已提交事务集合, 状态）去重，
因此首次发现违反的层即最短证据长度；同长度按事务 ID 序列字典序取最小。
"""
from __future__ import annotations

from .model import apply_transaction


def state_key(state):
    procs = tuple(sorted(
        (name, state.alive[name], state.generation[name])
        for name in state.alive))
    handles = tuple(sorted(
        (h.id, h.owner, h.object, tuple(sorted(h.rights)),
         h.transferable, h.provenance)
        for h in state.handles.values()))
    return (procs, handles)


def violating_provenances(model, state, constraint):
    """若状态违反约束，返回参与违反的来源 ID 元组（升序），否则返回 None。"""
    live = [h for h in state.handles.values()
            if model.process_compartment[h.owner] == constraint.compartment
            and (constraint.object is None or h.object == constraint.object)]
    if constraint.mode == "any":
        winners = [h for h in live if constraint.rights <= h.rights]
        if winners:
            return tuple(sorted({h.provenance for h in winners}))
        return None
    # aggregate：区内活句柄的权利并集覆盖约束权利组合
    union = frozenset().union(*(h.rights for h in live)) if live else frozenset()
    if constraint.rights <= union:
        contrib = [h for h in live if h.rights & constraint.rights]
        return tuple(sorted({h.provenance for h in contrib}))
    return None


def _has_cycle(preds):
    indeg = {k: len(v) for k, v in preds.items()}
    succ = {k: [] for k in preds}
    for node, ps in preds.items():
        for p in ps:
            succ[p].append(node)
    stack = [n for n, d in indeg.items() if d == 0]
    seen = 0
    while stack:
        n = stack.pop()
        seen += 1
        for m in succ[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                stack.append(m)
    return seen != len(preds)


class Auditor:
    """在基准先后关系 + 附加先后边之下审计保护约束。"""

    def __init__(self, model, extra_edges=()):
        self.model = model
        preds = {t.id: set() for t in model.transactions}
        for before, after in list(model.precedence) + list(extra_edges):
            preds[after].add(before)
        self.preds = {k: frozenset(v) for k, v in preds.items()}
        self.cyclic = _has_cycle(self.preds)
        self._extend_memo = {}

    def _commit(self, state, txn_id):
        return apply_transaction(self.model, state, self.model.txn_by_id[txn_id])

    def extendable(self, state, committed):
        """是否存在把剩余事务全部成功提交的先后关系合法补全。"""
        if self.cyclic:
            return False
        key = (state_key(state), committed)
        memo = self._extend_memo
        if key in memo:
            return memo[key]
        if len(committed) == len(self.model.transactions):
            return True
        result = False
        for txn in self.model.transactions:
            tid = txn.id
            if tid in committed or not self.preds[tid] <= committed:
                continue
            ns = self._commit(state, tid)
            if ns is not None and self.extendable(ns, committed | {tid}):
                result = True
                break
        memo[key] = result
        return result

    def find_violations(self):
        """返回 {constraint_id: (前缀元组, 来源元组)}。

        若不存在任何合法完整排列（先后关系成环，或总有事务无法提交），
        返回 None —— 此时违反无定义，且不允许以此充当“已修复”。
        """
        if self.cyclic:
            return None
        model = self.model
        initial = model.initial_state()
        if not self.extendable(initial, frozenset()):
            return None
        pending = {c.id: c for c in model.constraints}
        results = {}
        level = [((), initial, frozenset())]
        seen = {(state_key(initial), frozenset())}
        while level and pending:
            # 本层（同一前缀长度）检查所有未决约束
            for cid in list(pending):
                best = None
                for prefix, state, _committed in level:
                    provs = violating_provenances(model, state, pending[cid])
                    if provs is not None and (best is None or prefix < best[0]):
                        best = (prefix, provs)
                if best is not None:
                    results[cid] = best
                    del pending[cid]
            if not pending:
                break
            # 扩展下一层：只保留可延伸为合法完整排列的前缀
            next_map = {}
            for prefix, state, committed in level:
                for txn in model.transactions:
                    tid = txn.id
                    if tid in committed or not self.preds[tid] <= committed:
                        continue
                    ns = self._commit(state, tid)
                    if ns is None:
                        continue
                    nc = committed | {tid}
                    if not self.extendable(ns, nc):
                        continue
                    key = (state_key(ns), nc)
                    if key in seen:
                        continue
                    nprefix = prefix + (tid,)
                    cur = next_map.get(key)
                    if cur is None or nprefix < cur[0]:
                        next_map[key] = (nprefix, ns, nc)
            seen.update(next_map)
            level = list(next_map.values())
        return results


def find_min_patch(model):
    """求消除全部违反的最小成本候选边子集。

    补丁必须保留至少一个能成功提交全部事务的完整排列：
    使先后关系成环、或使某些事务永远无法提交的子集会被拒绝，
    即不允许通过制造无解来规避检查。
    并列最小成本按边 ID 排序序列的字典序取最小。
    """
    cands = list(model.candidate_edges)
    n = len(cands)
    subsets = []
    for mask in range(1 << n):
        cost = 0
        ids = []
        for i, c in enumerate(cands):
            if mask >> i & 1:
                cost += c.cost
                ids.append(c.id)
        subsets.append((cost, tuple(sorted(ids)), mask))
    subsets.sort(key=lambda x: (x[0], x[1]))
    for cost, ids, mask in subsets:
        extra = [(cands[i].before, cands[i].after)
                 for i in range(n) if mask >> i & 1]
        res = Auditor(model, extra).find_violations()
        if res is None:
            continue  # 无解排列不允许充当“修复”
        if not res:
            return {"solvable": True, "cost": cost, "edges": list(ids)}
    return {"solvable": False}
