# handlecompart

隔离进程句柄**抽象权限模型**审计器。输入只使用合成对象 ID 与六种操作，
规则、对象、进程均在输入中显式枚举，**不访问任何真实系统权限**。
纯 Python 3.12 标准库实现，Windows / 跨平台可用。

## 模型

- **进程**：名称 + 隔离区 + 实例世代。初始世代为 1 且存活；`exit` 后死亡；
  `rebuild` 复用名称、世代 +1、**不继承任何句柄**（仅死亡进程可重建）。
- **句柄**：ID、对象、权利集合、可转授位、来源（provenance）、持有者。
  句柄 ID 在全输入中唯一。
- **来源**：`open` 产生新来源（来源 ID = 新句柄 ID）；`copy` / `pass`
  保留来源。`revoke` 使指定来源的**所有副本**（含已跨区传递者）失效，
  同一对象的其他来源保持有效。

### 六种操作

| 操作 | 字段 | 合法条件 | 效果 |
| --- | --- | --- | --- |
| `open` | process, object, rights, transferable?, handle | 进程存活；存在覆盖请求权利（及可转授位）的打开规则 | 产生新句柄与**新来源** |
| `copy` | process, handle, new_handle, rights?, transferable? | 源句柄活且属于该进程；权利只能缩小；不能添加可转授位 | 新句柄**保留来源** |
| `pass` | process, handle, to_process, new_handle, rights?, transferable? | 源句柄可转授；目标进程存活；权利只能缩小；存在匹配的**区间许可** | 在目标进程产生新句柄，**来源不变**，发送方保留原句柄 |
| `revoke` | process, provenance | 发起方持有该来源的活句柄 | 该来源的全部副本失效 |
| `exit` | process | 进程存活 | 进程死亡，其全部句柄回收 |
| `rebuild` | process | 进程已死亡 | 同名新世代，无任何句柄 |

**区间许可**（`interval_permits`）：按事务在输入日志中的位置
（`first_transaction`..`last_transaction`，含端点）授权 `pass`，
与事务重排无关；许可限定源/目标隔离区、对象、可传递的最大权利集合，
以及是否允许保留可转授位。

**事务**：每个事务由若干操作构成，按输入顺序执行；任一操作非法则
**整批回滚**（等价于该排列不合法，见下）。

## 审计语义

- **合法完整排列**：符合先后关系（`precedence`）、且每个事务都能成功
  提交的完整排列。含回滚事务的排列不视为合法排列。
- **检查点**：初始状态与每次事务提交之后。
- **保护约束**（`constraints`）：`compartment` + 可选 `object` +
  `rights` 组合 + `mode`：
  - `aggregate`（默认）：该隔离区内活句柄的权利**并集**覆盖约束权利；
  - `any`：存在单个活句柄的权利集合覆盖约束权利。
- **违反证据**：在所有合法完整排列上判定是否存在违反；若存在，输出
  **最短事务前缀**；同长度按事务 ID 序列字典序取最小；并列出参与违反
  的**来源**。证据前缀本身必须能延伸为某个合法完整排列。
- 若不存在任何合法完整排列（先后关系成环，或总有事务无法提交），
  审计状态为 `no_valid_ordering`，违反无定义。

## 补丁语义

`candidate_edges` 给出允许加入的候选先后边及成本。`patch` 求消除全部
违反的**最小成本**子集；并列最小成本按边 ID 排序序列的字典序取最小。

**禁止通过制造无解规避检查**：补丁必须保留至少一个能成功提交全部事务
的完整排列。使先后关系成环、或使某些事务永远无法提交的子集会被拒绝，
即使它“消除”了所有违反。

## 输入模式

顶层 JSON 对象：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `rights` | 是 | 权利全集（字符串数组） |
| `objects` | 是 | 合成对象 ID 数组 |
| `compartments` | 是 | 隔离区数组 |
| `processes` | 是 | `[{name, compartment}]` |
| `open_rules` | 否 | `[{process, object, rights, transferable?}]` |
| `interval_permits` | 否 | `[{id, from_compartment, to_compartment, object, rights, transferable?, first_transaction, last_transaction}]` |
| `transactions` | 是 | `[{id, operations}]`，至多 18 个；数组顺序即日志顺序 |
| `precedence` | 否 | `[[before, after], ...]` 先后边 |
| `constraints` | 否 | `[{id, compartment, object?, rights, mode?}]` |
| `candidate_edges` | 否 | `[{id, before, after, cost}]`，至多 10 条 |

操作字段见上表；`copy`/`pass` 省略 `rights` 表示沿用源句柄权利，
省略 `transferable` 表示沿用源可转授位。样例见 `samples/`。

## CLI

```powershell
python -m handlecompart audit input.json [--out out.json] [--reference]
python -m handlecompart patch input.json [--out out.json] [--reference]
```

- `audit`：输出每条约束是否被违反、最短证据前缀与对应来源。
- `patch`：输出基准审计结果、最小成本补丁及补丁后验证。
- `--reference`：改用全排列参照实现（至多 8 个事务），用于交叉校验。
- 输入非法时退出码为 2 并输出 `{"status": "error", ...}`。

输出示例（`python -m handlecompart patch samples/reorder_violation.json`）：

```json
{
  "status": "ok",
  "base": { "violation_count": 1, "...": "..." },
  "patch": {"solvable": true, "cost": 2, "edges": ["e1"]},
  "patched": {"valid_ordering_exists": true, "violation_count": 0}
}
```

## 规模与复杂度

- 事务 ≤ 18、候选边 ≤ 10（装载时强制）。
- 主引擎按前缀长度做 BFS，按（已提交事务集合, 状态）去重，状态数
  上界约 2^n × 状态变体；可延伸性检查带记忆化。
- 补丁枚举 2^10 个子集，每个子集跑一次审计。
- 参照实现为 n! 全排列，仅供 ≤ 8 个事务的交叉校验。

## 测试

```powershell
python -m unittest discover -v
```

覆盖：事务回滚原子性、复制/传递的来源保留与权利收窄、区间许可、
撤回跨区副本、退出回收与同名重建（不继承句柄）、最短证据与并列排序、
证据可延伸性、最小成本补丁、**禁止制造无解规避检查**，以及主引擎与
全排列参照在 40 个随机小规模模型上的一致性。

## 目录结构

```
handlecompart/     模型（model）、引擎（engine）、参照（reference）、CLI（cli）
samples/           合成样例：重排违反、区间许可传递、退出重建
tests/             unittest：模型、引擎、参照交叉校验、CLI 端到端
```
