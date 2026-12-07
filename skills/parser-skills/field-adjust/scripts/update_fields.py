"""改值 - 修改已新增日志类型的固定值（路由键全链一致改）。

field-adjust 技能的 update 子命令（第六子命令，#17）：日志类型是子规则
分流的路由键，属系统保留字段——删除被 reserved_field_rejected 拦截、
再新增被 field_conflict 拦截，写错只能手编 JSON。本命令补上「改值」
通道：删不得，但改得。

CLI 用法:
    python update_fields.py --input <配置文件> --from <旧值> --to <新值>
                            [--output <路径>] [--no-export]

全链一致改（用户 2026-11-25 裁决「方案一」）——旧值在配置中的出现点
逐一同步，不做半截改：
- 子规则侧：normalize 日志类型条目值、addFields 绑定值、子规则名与
  description（名字以旧值开头时连带改名，如 ``防人司_x_json_子规则``）
- 入口侧：conditionMatch / redirect 路由条件（``original_log like '旧值'``
  等引用串与 redirect 精确值）、properties 的日志类型 sample 与解析
  规则链 sample（随子规则名同步）

输入未含引用旧值的入口规则时如实提示（白板阶段入口规则是独立文件，
对其单独再跑一次本命令即可）。

守卫链（任一命中整单拒绝，一行不写）:
- 旧值/新值为空、新旧相同 → ``invalid_input``
- 新值为引用型 ``%{...}`` → ``invalid_input``（路由键必须固定值）
- 旧值不存在于任何子规则 → ``field_not_found``（附现有日志类型清单）
- 新值已是其他子规则的日志类型 → ``field_conflict``（路由键不可重名）

不动的部分：original_log 等真实日志内容样本（日志内容不是引用）、
入口规则 ``日志类型: %{特征字段}`` 引用型映射、其余日志类型的全部
出现点、非命中子规则的一切。

输出契约与其余子命令一致：修改后 JSON（缺省 ``<输入名>_modified.json``）
+ Base64 导出 + stdout JSON 摘要；不原地覆盖输入。
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_SKILLS_ROOT = Path(__file__).resolve().parents[2]
if str(_SKILLS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILLS_ROOT))

from _shared import cli

LOG_TYPE_INDEX = "日志类型"
_ROUTE_FILTER_NAMES = ("conditionMatch", "redirect")


def _iter_log_type_bindings(entity: dict):
    """产出日志类型出现点的 (kind, node) 引用，kind ∈ {"normalize", "addFields"}。

    normalize 节点要求 index 同名且 result 为列表；addFields 节点要求
    fields 为字典（值是否命中由调用方判定）——读值与改值共用同一迭代，
    出现点形状只写这一处。
    """
    for entry in entity.get("normalize") or []:
        if (
            isinstance(entry, dict)
            and entry.get("index") == LOG_TYPE_INDEX
            and isinstance(entry.get("result"), list)
        ):
            yield "normalize", entry
    parser = entity.get("parser") or {}
    for filter_item in parser.get("filter") or []:
        if (
            isinstance(filter_item, dict)
            and filter_item.get("name") == "addFields"
            and isinstance(filter_item.get("fields"), dict)
        ):
            yield "addFields", filter_item


def _log_type_values(entity: dict) -> List[str]:
    """收集单条 entity 的全部日志类型值（normalize 条目 + addFields 绑定）。"""
    values: List[str] = []
    for kind, node in _iter_log_type_bindings(entity):
        if kind == "normalize":
            values.extend(v for v in node["result"] if isinstance(v, str))
        else:
            value = node["fields"].get(LOG_TYPE_INDEX)
            if isinstance(value, str):
                values.append(value)
    return values


def _entity_holds(entity: dict, value: str) -> bool:
    """该 entity 的日志类型是否持有指定值（normalize 或 addFields 任一）。"""
    return value in _log_type_values(entity)


def update_log_type(data: list, old_value: str, new_value: str) -> dict:
    """把日志类型固定值从 old_value 全链一致改为 new_value。

    守卫任一命中整单拒绝（原始数据不动）；命中后对副本执行全链替换。
    返回 {"status", "data", "message"}，错误时附稳定错误码 code。
    """
    if not data:
        return {"status": "error", "code": "invalid_input", "message": "输入数据为空"}
    if not old_value or not new_value:
        return {
            "status": "error",
            "code": "invalid_input",
            "message": "旧值与新值均不能为空",
        }
    if old_value == new_value:
        return {
            "status": "error",
            "code": "invalid_input",
            "message": f"新旧值相同（{old_value}），无需改值",
        }
    if new_value.startswith("%{"):
        return {
            "status": "error",
            "code": "invalid_input",
            "message": "日志类型是路由键，必须是固定值，不支持 %{...} 引用",
        }

    updated = copy.deepcopy(data)

    hits = [entity for entity in updated if _entity_holds(entity, old_value)]
    if not hits:
        existing = sorted(
            {v for entity in updated for v in _log_type_values(entity)}
        )
        listing = "、".join(existing) if existing else "（配置中没有任何日志类型字段）"
        return {
            "status": "error",
            "code": "field_not_found",
            "message": f"日志类型 '{old_value}' 不存在；现有的日志类型: {listing}",
        }

    # 路由键唯一校验：任何子规则（含命中自身）已持有新值 → 整单拒绝。
    # 命中子规则同时持有新旧两值的病态形态也在拦截之列（改后将出现重复新值）。
    for entity in updated:
        if new_value in _log_type_values(entity):
            return {
                "status": "error",
                "code": "field_conflict",
                "message": (
                    f"日志类型 '{new_value}' 已存在于子规则 "
                    f"'{entity.get('name')}'，路由键不可重名"
                ),
            }

    # --- 子规则侧：改名 + normalize 值 + addFields 绑定 ---
    renames: Dict[str, str] = {}
    rename_count = 0
    binding_count = 0
    for entity in hits:
        name = entity.get("name")
        if isinstance(name, str) and name.startswith(old_value):
            new_name = new_value + name[len(old_value):]
            renames[name] = new_name
            entity["name"] = new_name
            description = entity.get("description")
            if isinstance(description, str) and description.startswith(old_value):
                entity["description"] = new_value + description[len(old_value):]
            rename_count += 1
        for kind, node in _iter_log_type_bindings(entity):
            if kind == "normalize":
                node["result"] = [
                    new_value if v == old_value else v for v in node["result"]
                ]
            elif node["fields"].get(LOG_TYPE_INDEX) == old_value:
                node["fields"][LOG_TYPE_INDEX] = new_value
                binding_count += 1

    # --- 入口侧：路由条件 + properties（作用于全部 entity，命中即同步） ---
    route_count = 0
    property_count = 0
    for entity in updated:
        for filter_item in entity.get("parser", {}).get("filter") or []:
            if not isinstance(filter_item, dict) or filter_item.get(
                "name"
            ) not in _ROUTE_FILTER_NAMES:
                continue
            for case in filter_item.get("cases") or []:
                if not isinstance(case, dict):
                    continue
                value = case.get("value")
                if not isinstance(value, str):
                    continue
                if value == old_value:
                    case["value"] = new_value
                    route_count += 1
                elif f"'{old_value}'" in value:
                    case["value"] = value.replace(
                        f"'{old_value}'", f"'{new_value}'"
                    )
                    route_count += 1
        for prop in entity.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            if prop.get("key") == "log_type":
                sample = prop.get("sample")
                if isinstance(sample, list):
                    replaced = [new_value if v == old_value else v for v in sample]
                    if replaced != sample:
                        prop["sample"] = replaced
                        property_count += 1
                elif sample == old_value:
                    # 字符串形态 sample（非平台真实形态，等值即同步）
                    prop["sample"] = new_value
                    property_count += 1
            elif prop.get("key") == "rule_name_list" and isinstance(
                prop.get("sample"), list
            ):
                sample = prop["sample"]
                replaced = [
                    f"[{renames[v[1:-1]]}]"
                    if isinstance(v, str)
                    and v.startswith("[")
                    and v.endswith("]")
                    and v[1:-1] in renames
                    else v
                    for v in sample
                ]
                if replaced != sample:
                    prop["sample"] = replaced
                    property_count += 1

    message = (
        f"成功将 {len(hits)} 条子规则的日志类型 '{old_value}' 改为 '{new_value}'"
        f"（改名 {rename_count} 条、addFields 绑定 {binding_count} 处、"
        f"路由条件 {route_count} 处、properties {property_count} 处）"
    )
    if route_count == 0 and property_count == 0:
        message += "；输入未含引用旧值的入口规则，如有独立入口规则文件请对其再跑一次本命令"
    return {"status": "success", "data": updated, "message": message}


# ---------------------------------------------------------------------------
# CLI（文件输入/输出契约，同形骨架见 _shared/cli.py）
# ---------------------------------------------------------------------------

_SPEC = cli.CliSpec(
    prog="update_fields.py",
    description=(
        "修改已新增日志类型的固定值（路由键全链一致改：子规则值/绑定/名称 "
        "+ 入口路由条件与 properties）"
    ),
    arguments=(
        (
            ("--from",),
            {
                "required": True,
                "dest": "old_value",
                "help": "当前日志类型值（旧路由键，须已存在于配置）",
            },
        ),
        (
            ("--to",),
            {
                "required": True,
                "dest": "new_value",
                "help": "新日志类型值（固定值，不支持 %%{...} 引用）",
            },
        ),
    ),
    # 改值按旧值全链寻址，不支持也不需要 --target / --group
    with_group=False,
    with_target=False,
    execute=lambda args, data, target_names: update_log_type(
        data, args.old_value, args.new_value
    ),
)


def main(argv: Optional[List[str]] = None) -> int:
    return cli.run_cli(_SPEC, argv)


if __name__ == "__main__":
    sys.exit(main())
