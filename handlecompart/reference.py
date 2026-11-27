"""小规模全排列参照实现。

直接枚举事务的全部排列，逐个模拟并检查，用于交叉校验主引擎
（handlecompart.engine）。复杂度 O(n! · n)，仅适用于极少事务
（建议不超过 8 个）。
"""
from __future__ import annotations

import itertools

from .engine import violating_provenances
from .model import apply_transaction

REFERENCE_MAX_TRANSACTIONS = 8


def brute_force_audit(model, extra_edges=()):
    """与 Auditor.find_violations 语义相同的暴力参照。

    返回 {constraint_id: (前缀元组, 来源元组)}；
    若不存在合法完整排列（含先后关系成环）返回 None。
    """
    if len(model.transactions) > REFERENCE_MAX_TRANSACTIONS:
        raise ValueError(
            f"参照实现至多支持 {REFERENCE_MAX_TRANSACTIONS} 个事务")
    edges = set(model.precedence) | set(extra_edges)
    ids = [t.id for t in model.transactions]
    results = {}
    any_valid = False
    for perm in itertools.permutations(ids):
        pos = {tid: i for i, tid in enumerate(perm)}
        if any(pos[a] >= pos[b] for a, b in edges):
            continue
        state = model.initial_state()
        checkpoints = [((), state)]
        ok = True
        for i, tid in enumerate(perm):
            ns = apply_transaction(model, state, model.txn_by_id[tid])
            if ns is None:
                ok = False  # 含回滚事务的排列不合法
                break
            state = ns
            checkpoints.append((perm[: i + 1], state))
        if not ok:
            continue
        any_valid = True
        for prefix, st in checkpoints:
            for c in model.constraints:
                provs = violating_provenances(model, st, c)
                if provs is not None:
                    cur = results.get(c.id)
                    if cur is None or (len(prefix), prefix) < (len(cur[0]), cur[0]):
                        results[c.id] = (tuple(prefix), provs)
    if not any_valid:
        return None
    return results


def brute_force_min_patch(model):
    """与 engine.find_min_patch 语义相同的暴力参照（子集枚举顺序一致）。"""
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
        res = brute_force_audit(model, extra)
        if res is None:
            continue
        if not res:
            return {"solvable": True, "cost": cost, "edges": list(ids)}
    return {"solvable": False}
