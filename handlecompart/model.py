"""handlecompart 的抽象句柄权限模型。

模型只操作输入中显式枚举的合成对象、进程、规则与许可，
不访问任何真实系统权限。

核心概念：
- 进程：名称 + 隔离区 + 实例世代（初始世代 1、存活）。退出后死亡，
  重建复用名称、世代 +1、不继承任何句柄。
- 句柄：ID、对象、权利集合、可转授位、来源、持有者。
- 来源（provenance）：open 产生新来源（来源 ID = 新句柄 ID）；
  copy / pass 保留来源。revoke 使指定来源的全部副本失效，
  同一对象的其他来源保持有效。
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_TRANSACTIONS = 18
MAX_CANDIDATE_EDGES = 10

OP_KINDS = ("open", "copy", "pass", "revoke", "exit", "rebuild")


class ModelError(ValueError):
    """输入模型非法（模式错误或引用未声明）。"""


class IllegalOp(Exception):
    """单步操作在当前状态下非法；所属事务应整体回滚。"""


# ---------------------------------------------------------------- 数据结构

@dataclass(frozen=True)
class OpenRule:
    process: str
    object: str
    rights: frozenset
    transferable: bool


@dataclass(frozen=True)
class IntervalPermit:
    """区间许可：授权一次 pass。区间按事务在输入日志中的位置（含端点）解释。"""
    id: str
    from_compartment: str
    to_compartment: str
    object: str
    rights: frozenset
    transferable: bool
    first_index: int
    last_index: int


@dataclass(frozen=True)
class Constraint:
    """保护约束。mode: "aggregate"（区内活句柄权利并集）或 "any"（单句柄）。"""
    id: str
    compartment: str
    object: str | None
    rights: frozenset
    mode: str


@dataclass(frozen=True)
class CandidateEdge:
    id: str
    before: str
    after: str
    cost: int


@dataclass(frozen=True)
class Handle:
    id: str
    object: str
    rights: frozenset
    transferable: bool
    provenance: str
    owner: str


@dataclass
class State:
    alive: dict          # process -> bool
    generation: dict     # process -> int
    handles: dict        # handle_id -> Handle（仅活句柄）

    def copy(self) -> "State":
        return State(dict(self.alive), dict(self.generation), dict(self.handles))


@dataclass
class Transaction:
    id: str
    index: int           # 在输入日志中的位置（区间许可据此解释）
    operations: tuple


@dataclass
class Model:
    rights: frozenset
    objects: frozenset
    compartments: frozenset
    process_compartment: dict
    open_rules: tuple
    permits: tuple
    transactions: tuple          # 日志顺序
    txn_by_id: dict
    precedence: tuple            # ((before, after), ...)
    constraints: tuple
    candidate_edges: tuple

    def initial_state(self) -> State:
        return State(
            alive={p: True for p in self.process_compartment},
            generation={p: 1 for p in self.process_compartment},
            handles={},
        )


# ---------------------------------------------------------------- 输入校验

def _require(cond, msg):
    if not cond:
        raise ModelError(msg)


def _str_set(value, what):
    _require(isinstance(value, list)
             and all(isinstance(x, str) and x for x in value),
             f"{what} 必须是非空字符串数组")
    _require(len(set(value)) == len(value), f"{what} 存在重复项")
    return frozenset(value)


def _rights_subset(value, universe, what):
    _require(isinstance(value, list)
             and all(isinstance(x, str) for x in value),
             f"{what}: rights 必须是字符串数组")
    fs = frozenset(value)
    _require(len(fs) == len(value), f"{what}: rights 存在重复")
    _require(bool(fs), f"{what}: rights 不能为空")
    _require(fs <= universe,
             f"{what}: rights 含未声明权利 {sorted(fs - universe)}")
    return fs


def _opt_bool(mapping, field, default, what):
    if field not in mapping or mapping[field] is None:
        return default
    v = mapping[field]
    _require(isinstance(v, bool), f"{what}: {field} 必须是布尔值")
    return v


def _validate_op(op, txn_id, processes, objects, rights, handle_ids):
    what = f"事务 {txn_id} 的操作"
    _require(isinstance(op, dict), f"{what} 必须是对象")
    kind = op.get("op")
    _require(kind in OP_KINDS, f"{what} 类型未知: {kind!r}")
    out = {"op": kind}

    def req_str(field):
        v = op.get(field)
        _require(isinstance(v, str) and v,
                 f"{what}({kind}) 缺少字符串字段 {field}")
        return v

    def req_process(field="process"):
        v = req_str(field)
        _require(v in processes, f"{what}({kind}) 的进程未声明: {v!r}")
        return v

    def new_handle(field):
        v = req_str(field)
        _require(v not in handle_ids, f"句柄 ID 在全输入中重复: {v}")
        handle_ids.add(v)
        return v

    if kind == "open":
        out["process"] = req_process()
        obj = req_str("object")
        _require(obj in objects, f"{what}(open) 的对象未声明: {obj!r}")
        out["object"] = obj
        out["rights"] = _rights_subset(op.get("rights"), rights, what)
        out["transferable"] = _opt_bool(op, "transferable", False, what)
        out["handle"] = new_handle("handle")
    elif kind in ("copy", "pass"):
        out["process"] = req_process()
        out["handle"] = req_str("handle")
        out["new_handle"] = new_handle("new_handle")
        out["rights"] = (None if op.get("rights") is None
                         else _rights_subset(op.get("rights"), rights, what))
        out["transferable"] = _opt_bool(op, "transferable", None, what)
        if kind == "pass":
            out["to_process"] = req_process("to_process")
    elif kind == "revoke":
        out["process"] = req_process()
        out["provenance"] = req_str("provenance")
    else:  # exit / rebuild
        out["process"] = req_process()
    return out


def load_model(data) -> Model:
    """把输入 JSON 字典校验并装载为 Model；非法输入抛出 ModelError。"""
    if not isinstance(data, dict):
        raise ModelError("输入必须是 JSON 对象")
    rights = _str_set(data.get("rights"), "rights")
    _require(bool(rights), "rights 不能为空")
    objects = _str_set(data.get("objects"), "objects")
    compartments = _str_set(data.get("compartments"), "compartments")

    processes = data.get("processes")
    _require(isinstance(processes, list) and bool(processes),
             "processes 必须是非空数组")
    process_compartment = {}
    for i, proc in enumerate(processes):
        what = f"processes[{i}]"
        _require(isinstance(proc, dict), f"{what} 必须是对象")
        name = proc.get("name")
        comp = proc.get("compartment")
        _require(isinstance(name, str) and name, f"{what} 缺少 name")
        _require(name not in process_compartment, f"进程名重复: {name}")
        _require(comp in compartments, f"{what} 的隔离区未声明: {comp!r}")
        process_compartment[name] = comp

    open_rules = []
    for i, rule in enumerate(data.get("open_rules") or []):
        what = f"open_rules[{i}]"
        _require(isinstance(rule, dict), f"{what} 必须是对象")
        proc = rule.get("process")
        obj = rule.get("object")
        _require(proc in process_compartment, f"{what} 的进程未声明: {proc!r}")
        _require(obj in objects, f"{what} 的对象未声明: {obj!r}")
        open_rules.append(OpenRule(
            process=proc, object=obj,
            rights=_rights_subset(rule.get("rights"), rights, what),
            transferable=_opt_bool(rule, "transferable", False, what),
        ))

    raw_txns = data.get("transactions")
    _require(isinstance(raw_txns, list) and bool(raw_txns),
             "transactions 必须是非空数组")
    _require(len(raw_txns) <= MAX_TRANSACTIONS,
             f"事务数超过上限 {MAX_TRANSACTIONS}")
    transactions = []
    txn_by_id = {}
    handle_ids = set()
    for index, raw in enumerate(raw_txns):
        what = f"transactions[{index}]"
        _require(isinstance(raw, dict), f"{what} 必须是对象")
        tid = raw.get("id")
        _require(isinstance(tid, str) and tid, f"{what} 缺少 id")
        _require(tid not in txn_by_id, f"事务 id 重复: {tid}")
        ops = raw.get("operations", [])
        _require(isinstance(ops, list), f"事务 {tid} 的 operations 必须是数组")
        norm = tuple(
            _validate_op(op, tid, process_compartment, objects, rights, handle_ids)
            for op in ops)
        txn = Transaction(id=tid, index=index, operations=norm)
        transactions.append(txn)
        txn_by_id[tid] = txn

    permits = []
    seen_permit_ids = set()
    for i, pm in enumerate(data.get("interval_permits") or []):
        what = f"interval_permits[{i}]"
        _require(isinstance(pm, dict), f"{what} 必须是对象")
        pid = pm.get("id")
        _require(isinstance(pid, str) and pid, f"{what} 缺少 id")
        _require(pid not in seen_permit_ids, f"区间许可 id 重复: {pid}")
        seen_permit_ids.add(pid)
        fc = pm.get("from_compartment")
        tc = pm.get("to_compartment")
        _require(fc in compartments, f"{what} 的源隔离区未声明: {fc!r}")
        _require(tc in compartments, f"{what} 的目标隔离区未声明: {tc!r}")
        obj = pm.get("object")
        _require(obj in objects, f"{what} 的对象未声明: {obj!r}")
        first = pm.get("first_transaction")
        last = pm.get("last_transaction")
        _require(first in txn_by_id,
                 f"{what} 的 first_transaction 未声明: {first!r}")
        _require(last in txn_by_id,
                 f"{what} 的 last_transaction 未声明: {last!r}")
        fi, li = txn_by_id[first].index, txn_by_id[last].index
        _require(fi <= li, f"{what} 的区间端点顺序非法")
        permits.append(IntervalPermit(
            id=pid, from_compartment=fc, to_compartment=tc, object=obj,
            rights=_rights_subset(pm.get("rights"), rights, what),
            transferable=_opt_bool(pm, "transferable", True, what),
            first_index=fi, last_index=li))

    precedence = []
    for i, edge in enumerate(data.get("precedence") or []):
        what = f"precedence[{i}]"
        _require(isinstance(edge, (list, tuple)) and len(edge) == 2,
                 f"{what} 必须是 [before, after] 二元组")
        a, b = edge
        _require(a in txn_by_id and b in txn_by_id,
                 f"{what} 引用了未声明事务")
        _require(a != b, f"{what} 不能是自环")
        precedence.append((a, b))

    constraints = []
    seen_c = set()
    for i, c in enumerate(data.get("constraints") or []):
        what = f"constraints[{i}]"
        _require(isinstance(c, dict), f"{what} 必须是对象")
        cid = c.get("id")
        _require(isinstance(cid, str) and cid, f"{what} 缺少 id")
        _require(cid not in seen_c, f"约束 id 重复: {cid}")
        seen_c.add(cid)
        comp = c.get("compartment")
        _require(comp in compartments, f"{what} 的隔离区未声明: {comp!r}")
        obj = c.get("object")
        _require(obj is None or obj in objects,
                 f"{what} 的对象未声明: {obj!r}")
        mode = c.get("mode", "aggregate")
        _require(mode in ("aggregate", "any"),
                 f"{what} 的 mode 必须是 aggregate 或 any")
        constraints.append(Constraint(
            id=cid, compartment=comp, object=obj,
            rights=_rights_subset(c.get("rights"), rights, what), mode=mode))

    cands_raw = data.get("candidate_edges") or []
    _require(isinstance(cands_raw, list), "candidate_edges 必须是数组")
    _require(len(cands_raw) <= MAX_CANDIDATE_EDGES,
             f"候选先后边超过上限 {MAX_CANDIDATE_EDGES}")
    candidate_edges = []
    seen_e = set()
    for i, e in enumerate(cands_raw):
        what = f"candidate_edges[{i}]"
        _require(isinstance(e, dict), f"{what} 必须是对象")
        eid = e.get("id")
        _require(isinstance(eid, str) and eid, f"{what} 缺少 id")
        _require(eid not in seen_e, f"候选边 id 重复: {eid}")
        seen_e.add(eid)
        before = e.get("before")
        after = e.get("after")
        _require(before in txn_by_id and after in txn_by_id,
                 f"{what} 引用了未声明事务")
        _require(before != after, f"{what} 不能是自环")
        cost = e.get("cost")
        _require(isinstance(cost, int) and not isinstance(cost, bool)
                 and cost >= 0,
                 f"{what} 的 cost 必须是非负整数")
        candidate_edges.append(CandidateEdge(id=eid, before=before,
                                             after=after, cost=cost))

    return Model(
        rights=rights,
        objects=objects,
        compartments=compartments,
        process_compartment=process_compartment,
        open_rules=tuple(open_rules),
        permits=tuple(permits),
        transactions=tuple(transactions),
        txn_by_id=txn_by_id,
        precedence=tuple(precedence),
        constraints=tuple(constraints),
        candidate_edges=tuple(candidate_edges),
    )


# ---------------------------------------------------------------- 操作语义

def apply_transaction(model: Model, state: State, txn: Transaction):
    """提交事务，返回新状态；任一操作非法则整体回滚，返回 None（state 不变）。"""
    st = state.copy()
    for op in txn.operations:
        try:
            _apply_op(model, st, txn, op)
        except IllegalOp:
            return None
    return st


def _require_alive(model, st, process):
    if process not in model.process_compartment or not st.alive[process]:
        raise IllegalOp(f"进程不可用（不存在或已退出）: {process}")


def _apply_op(model, st, txn, op):
    kind = op["op"]

    if kind == "open":
        proc = op["process"]
        _require_alive(model, st, proc)
        rights = frozenset(op["rights"])
        transferable = op["transferable"]
        allowed = any(
            r.process == proc and r.object == op["object"]
            and rights <= r.rights and (not transferable or r.transferable)
            for r in model.open_rules)
        if not allowed:
            raise IllegalOp(f"open 无匹配打开规则: {proc}/{op['object']}")
        hid = op["handle"]
        if hid in st.handles:
            raise IllegalOp(f"句柄 ID 冲突: {hid}")
        # open 产生新来源：来源 ID = 新句柄 ID
        st.handles[hid] = Handle(hid, op["object"], rights, transferable, hid, proc)

    elif kind == "copy":
        proc = op["process"]
        _require_alive(model, st, proc)
        src = st.handles.get(op["handle"])
        if src is None or src.owner != proc:
            raise IllegalOp(f"copy 的源句柄不活或不属于该进程: {op['handle']}")
        rights = src.rights if op["rights"] is None else frozenset(op["rights"])
        if not rights or not rights <= src.rights:
            raise IllegalOp("copy 不能扩大权利集合")
        transferable = src.transferable if op["transferable"] is None else op["transferable"]
        if transferable and not src.transferable:
            raise IllegalOp("copy 不能添加可转授位")
        nh = op["new_handle"]
        if nh in st.handles:
            raise IllegalOp(f"句柄 ID 冲突: {nh}")
        # copy 保留来源
        st.handles[nh] = Handle(nh, src.object, rights, transferable,
                                src.provenance, proc)

    elif kind == "pass":
        proc = op["process"]
        _require_alive(model, st, proc)
        src = st.handles.get(op["handle"])
        if src is None or src.owner != proc:
            raise IllegalOp(f"pass 的源句柄不活或不属于该进程: {op['handle']}")
        if not src.transferable:
            raise IllegalOp("pass 的源句柄缺少可转授位")
        target = op["to_process"]
        _require_alive(model, st, target)
        rights = src.rights if op["rights"] is None else frozenset(op["rights"])
        if not rights or not rights <= src.rights:
            raise IllegalOp("pass 不能扩大权利集合")
        transferable = src.transferable if op["transferable"] is None else op["transferable"]
        if transferable and not src.transferable:
            raise IllegalOp("pass 不能添加可转授位")
        fc = model.process_compartment[proc]
        tc = model.process_compartment[target]
        permitted = any(
            pm.from_compartment == fc and pm.to_compartment == tc
            and pm.object == src.object and rights <= pm.rights
            and (not transferable or pm.transferable)
            and pm.first_index <= txn.index <= pm.last_index
            for pm in model.permits)
        if not permitted:
            raise IllegalOp("pass 无匹配区间许可")
        nh = op["new_handle"]
        if nh in st.handles:
            raise IllegalOp(f"句柄 ID 冲突: {nh}")
        # pass 不改变来源；发送方保留自己的句柄
        st.handles[nh] = Handle(nh, src.object, rights, transferable,
                                src.provenance, target)

    elif kind == "revoke":
        proc = op["process"]
        _require_alive(model, st, proc)
        prov = op["provenance"]
        if not any(h.provenance == prov and h.owner == proc
                   for h in st.handles.values()):
            raise IllegalOp(f"revoke 要求发起方持有该来源的活句柄: {prov}")
        # 指定来源的所有副本失效；同一对象的其他来源保持有效
        st.handles = {k: h for k, h in st.handles.items()
                      if h.provenance != prov}

    elif kind == "exit":
        proc = op["process"]
        _require_alive(model, st, proc)
        st.alive[proc] = False
        st.handles = {k: h for k, h in st.handles.items() if h.owner != proc}

    elif kind == "rebuild":
        proc = op["process"]
        if proc not in model.process_compartment or st.alive[proc]:
            raise IllegalOp(f"rebuild 要求进程已退出: {proc}")
        # 复用名称、世代 +1、不继承任何句柄
        st.alive[proc] = True
        st.generation[proc] += 1

    else:  # pragma: no cover - load_model 已拦截
        raise IllegalOp(f"未知操作: {kind}")
