"""handlecompart 的 JSON 命令行接口。"""
from __future__ import annotations

import argparse
import json
import sys

from . import engine, reference
from .model import ModelError, load_model


def _audit_dict(model, use_reference=False):
    if use_reference:
        res = reference.brute_force_audit(model)
    else:
        res = engine.Auditor(model).find_violations()
    if res is None:
        return {
            "status": "no_valid_ordering",
            "valid_ordering_exists": False,
            "constraints": [{"id": c.id, "violated": None}
                            for c in model.constraints],
            "violation_count": None,
        }
    cons = []
    for c in model.constraints:
        if c.id in res:
            prefix, provs = res[c.id]
            cons.append({
                "id": c.id,
                "violated": True,
                "length": len(prefix),
                "prefix": list(prefix),
                "provenances": list(provs),
            })
        else:
            cons.append({"id": c.id, "violated": False})
    return {
        "status": "ok",
        "valid_ordering_exists": True,
        "constraints": cons,
        "violation_count": sum(1 for c in cons if c["violated"]),
    }


def _patch_dict(model, use_reference=False):
    base = _audit_dict(model, use_reference)
    out = {"status": "ok", "base": base}
    if not base["valid_ordering_exists"]:
        out["patch"] = {
            "solvable": False,
            "reason": "基准输入已不存在可成功提交全部事务的完整排列，"
                      "加入先后边无法修复",
        }
        return out
    if use_reference:
        sol = reference.brute_force_min_patch(model)
    else:
        sol = engine.find_min_patch(model)
    out["patch"] = sol
    if sol["solvable"]:
        by_id = {e.id: e for e in model.candidate_edges}
        extra = [(by_id[i].before, by_id[i].after) for i in sol["edges"]]
        if use_reference:
            res = reference.brute_force_audit(model, extra)
        else:
            res = engine.Auditor(model, extra).find_violations()
        out["patched"] = {
            "valid_ordering_exists": res is not None,
            "violation_count": None if res is None else len(res),
        }
    return out


def _emit(report, out_path, code):
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="handlecompart",
        description="隔离进程句柄抽象权限模型审计器"
                    "（纯合成输入，不访问真实系统权限）")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, helptext in (
            ("audit", "审计保护约束，输出最短违反证据"),
            ("patch", "求消除全部违反的最小成本先后边补丁")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("input", help="输入 JSON 文件路径")
        p.add_argument("--out", help="结果写出的 JSON 文件路径（默认标准输出）")
        p.add_argument("--reference", action="store_true",
                       help="改用全排列参照实现（仅适用于极少事务）")
    args = parser.parse_args(argv)

    try:
        with open(args.input, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        model = load_model(data)
    except OSError as exc:
        return _emit({"status": "error", "error": f"无法读取输入: {exc}"},
                     args.out, 2)
    except (json.JSONDecodeError, ModelError) as exc:
        return _emit({"status": "error", "error": str(exc)}, args.out, 2)

    if args.reference and len(model.transactions) > reference.REFERENCE_MAX_TRANSACTIONS:
        return _emit({
            "status": "error",
            "error": f"参照实现至多支持 {reference.REFERENCE_MAX_TRANSACTIONS} 个事务",
        }, args.out, 2)

    if args.command == "audit":
        report = _audit_dict(model, args.reference)
    else:
        report = _patch_dict(model, args.reference)
    return _emit(report, args.out, 0)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
