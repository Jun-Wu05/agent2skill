"""映射收口 - 校验宿主 agent 判定并产出映射结果、事件标注与入口规则。

field-mapping 技能的阶段②脚本（收口）：宿主 agent 读取阶段①
（mapping_candidates.py）产出的候选单后，为每个待映射字段判定标准字段
（mappings.json，两列精简契约）并可为每条子规则判定事件名称（22 分类
名单内）。本脚本做确定性收口——sanitize（裁剪臆造/回填遗漏/黑名单与
候选外降级）、枚举字段短路合并（自动判定优先）、一对一占用裁决（既有
映射恒赢 → 精确命中 → 相似度 → 原行序）、写回、事件标注（级别查表
绑定、非法不写）与入口规则生成（白板路径），并按平台下载命名导出 Base64。

CLI 用法:
    白板路径:  python mapping_finalize.py --subrules <白板子规则.json>
                                    --classified <分类结果.json> --mappings <判定.json>
                                    --vendor <厂商> --product <产品>
                                    [--output ...] [--entry-output ...] [--no-export]
    配置路径:  python mapping_finalize.py --config <配置文件> --mappings <判定.json>
                                    [--output ...] [--no-export]

mappings.json 契约（宿主 agent 语义层）:
    {"mappings": [{"field": "<原始字段名>", "standard": "<中文系统属性名>|未匹配"}],
     "events":   [{"rule_name": "<子规则名>", "event_name": "<22 分类名>"}]}
    （裸数组视为纯 mappings，无 events）

输出:
    白板路径（输入同目录，最终产物带「厂商+产品」前缀，如 360epp_入口规则_…）:
        汇总子规则 Base64（汇总子规则_YYYYMMDD_HHMM.txt）+ 入口规则 Base64
        （入口规则_YYYYMMDD_HHMM.txt）+ 字段映射对应表 xlsx
        （字段映射对应表_YYYYMMDD_HHMM.xlsx——每子规则一张 sheet，头部标注
        日志类型/事件名称/事件级别/威胁类型/操作类型，明细 原始字段|标准字段|状态）；
        中间产物写系统临时目录（stdout 照报路径）: 映射后子规则 JSON
        （<输入名>_子规则_映射后.json）、入口规则 JSON（<输入名>_入口规则.json）
    配置路径: 映射后配置 JSON（缺省 <输入名>_映射后配置.json）+ Base64 导出
        （映射后配置_YYYYMMDD_HHMM.txt）
    两者均附 stdout JSON 摘要（映射/未匹配/短路/sanitize/冲突/事件统计）。

版本守卫（guide.md 纪律，脚本不做）：重新收口前确认白板子规则未因重新
分类而重建——白板重建会使 mappings.json 判定失去依据。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SKILLS_ROOT = Path(__file__).resolve().parents[2]
if str(_SKILLS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILLS_ROOT))
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _shared import report as skill_report
from _shared import standard_catalog
from _shared.candidate_retrieval import (
    DEFAULT_TOP_K,
    CandidateRetriever,
    detect_value_prior,
)
from _shared.config_io import ConfigIOError, load_entities
from _shared.event_binding import (
    ALL_EVENT_NAMES,
    EVENT_NAME_LEVEL_BINDING,
    apply_event_fields_to_sub_rules,
)
from _shared.mapping_apply import (
    apply_decisions_to_config,
    apply_decisions_to_subrules,
    collect_config_rules,
    collect_existing_occupants,
    collect_expected_fields,
    collect_subrule_rules,
    resolve_occupancy_conflicts,
    sanitize_decisions,
)
from _shared.rule_gen import (
    RuleSourceFields,
    detect_entry_format,
    generate_entry_rule,
)
import mapping_candidates as _mc


from _shared.report import print_error as _print_error


def _load_json_file(path: str, what: str):
    file_path = Path(path)
    if not file_path.is_file():
        return None, _print_error("input_required", f"找不到{what}: {file_path}")
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return None, _print_error("invalid_input", f"{what}不是合法 JSON: {exc}")
    return data, None


def _parse_mappings(raw: Any) -> Tuple[List[Any], List[Any]]:
    """mappings.json → (mappings 数组, events 数组)；裸数组视为纯 mappings。"""
    if isinstance(raw, list):
        return raw, []
    if isinstance(raw, dict):
        mappings = raw.get("mappings")
        events = raw.get("events")
        if events is None:
            events = []
        if not isinstance(mappings, list):
            raise ValueError("mappings 必须是数组")
        if not isinstance(events, list):
            raise ValueError("events 必须是数组")
        return mappings, events
    raise ValueError("mappings.json 须为 {mappings, events} 对象或裸数组")


def _enum_auto_decisions(
    expected_fields: List[str], catalog: standard_catalog.StandardFieldCatalog
) -> Dict[str, standard_catalog.StandardField]:
    """枚举字段确定性短路：{字段: 目录记录}。"""
    auto: Dict[str, standard_catalog.StandardField] = {}
    for field in expected_fields:
        short = standard_catalog.resolve_enum_field(field, catalog)
        if short is None:
            continue
        record = catalog.lookup(short[0])
        if record is not None:
            auto[field] = record
    return auto


def _collect_event_judgments(events: List[Any], rule_names: set) -> Tuple[Dict[str, str], Dict[str, list]]:
    """events 段 → ({规则名: 事件名}, 跳过明细)；非法/未知不写（宁缺勿错）。"""
    judgments: Dict[str, str] = {}
    unknown: List[str] = []
    invalid: List[str] = []
    for item in events:
        if not isinstance(item, dict):
            invalid.append(str(item))
            continue
        rule_name = str(item.get("rule_name", "") or "")
        event_name = str(item.get("event_name", "") or "")
        if rule_name not in rule_names:
            unknown.append(rule_name)
            continue
        if event_name not in ALL_EVENT_NAMES:
            invalid.append(rule_name)
            continue
        judgments[rule_name] = event_name
    return judgments, {
        "unknown_rule": sorted(set(unknown)),
        "invalid_event": sorted(set(invalid)),
    }


def _base_stem(path: Path) -> str:
    """子规则输入名去掉 _白板子规则/_subrules（或历史 .subrules）后缀作为产物基名。"""
    stem = path.stem
    for suffix in ("_白板子规则", "_subrules", ".subrules"):
        if stem.endswith(suffix):
            return stem[: -len(suffix)]
    return stem


def _extract_chain_value(entity: dict, index: str):
    """从 entity normalize 读取链路持有字段的值（日志类型/威胁类型/操作类型）。"""
    for entry in entity.get("normalize") or []:
        if isinstance(entry, dict) and entry.get("index") == index:
            result = entry.get("result")
            if isinstance(result, list) and result:
                return str(result[0])
    return None


def _rule_logtype(entity: dict, name: str, logtypes: List[str]) -> str:
    """子规则 → 日志类型：normalize 链路值优先，否则按规则名最长前缀匹配。

    json 白板子规则没有「日志类型」normalize 条目（只有 kv 路径有）；
    规则名形如 ``{logtype}_{feature_field}_json_子规则`` / ``{logtype}_kv_子规则``，
    用分类结果的 logtype 清单做最长前缀匹配（处理 logtype 互为前缀的歧义）。
    """
    chained = _extract_chain_value(entity, "日志类型")
    if chained:
        return chained
    candidates = [lt for lt in logtypes if lt and name.startswith(lt + "_")]
    if candidates:
        return max(candidates, key=len)
    return name


def _build_mapping_table_sheets(
    mapped: List[dict],
    judgments: Dict[str, str],
    catalog: standard_catalog.StandardFieldCatalog,
    logtypes: List[str],
) -> List[dict]:
    """映射后子规则 → 对应表 sheets（用户裁决 2026-12-07：快照定位）。

    每子规则一张 sheet，sheet 名 = 日志类型；头部标注日志类型/事件名称/
    事件级别（威胁类型/操作类型有值才加行），明细为「原始字段 | 标准字段 |
    状态」，链路持有字段（事件名称/事件级别/日志类型）不进明细。
    """
    reverse = {
        field.field_name: field.system_property_name
        for field in catalog.fields
    }
    chain_held = {"事件名称", "事件级别", "日志类型"}
    sheets: List[dict] = []
    for entity in mapped:
        name = str(entity.get("name", "") or "")
        logtype = _rule_logtype(entity, name, logtypes)
        event_name = judgments.get(name) or _extract_chain_value(entity, "事件名称")
        event_level = (
            EVENT_NAME_LEVEL_BINDING.get(event_name)
            if event_name
            else _extract_chain_value(entity, "事件级别")
        )
        threat = _extract_chain_value(entity, "威胁类型")
        operation = _extract_chain_value(entity, "操作类型")

        grid: List[Any] = [
            ["日志类型", logtype],
            ["事件名称", event_name or "-"],
            ["事件级别", event_level or "-"],
        ]
        if threat:
            grid.append(["威胁类型", threat])
        if operation:
            grid.append(["操作类型", operation])
        # 每个日志类型附一条样例日志（用户裁决 2026-12-07）
        sample = str(entity.get("sample", "") or "")
        if sample:
            grid.append(["样例日志", sample])
        grid.append([])
        grid.append(["原始字段", "标准字段", "状态"])
        for entry in entity.get("normalize") or []:
            if not isinstance(entry, dict):
                continue
            index = str(entry.get("index", "") or "")
            if not index or index in chain_held:
                continue
            field_eng = str(entry.get("field", "") or "")
            if field_eng:
                grid.append([index, reverse.get(field_eng, field_eng), "已映射"])
            else:
                grid.append([index, "-", "未匹配"])
        sheets.append({"name": logtype, "grid": grid})
    return sheets


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mapping_finalize.py",
        description="映射收口：sanitize + 占用裁决 + 写回 + 事件标注 + 入口规则 + 导出（阶段②：收口）",
    )
    parser.add_argument("--subrules", default=None, help="白板子规则 JSON 路径（白板路径）")
    parser.add_argument("--config", default=None, help="配置文件路径（配置路径，Base64/JSON/TXT）")
    parser.add_argument("--mappings", required=True, help="宿主 agent 判定 JSON 路径")
    parser.add_argument(
        "--candidates", default=None,
        help=(
            "阶段①候选单 JSON 路径（可选；给定时其中的 source=agent 候选"
            "（WS3 提名合并产物）不被「候选外」降级）"
        ),
    )
    parser.add_argument("--classified", default=None, help="分类结果 JSON 路径（log-classification 产物，白板路径必填）")
    parser.add_argument("--vendor", default=None, help="数据源厂商（白板路径必填）")
    parser.add_argument("--product", default=None, help="数据源产品（白板路径必填）")
    parser.add_argument("--output", "-o", default=None, help="映射结果 JSON 输出路径（缺省按路径命名）")
    parser.add_argument("--entry-output", default=None, help=f"入口规则 JSON 输出路径（仅白板路径，缺省 <输入名>{skill_report.DEFAULT_OUTPUT_SUFFIXES['entry_rules']}）")
    parser.add_argument("--no-export", action="store_true", help="不产出 Base64 导出文件（缺省会一并产出）")
    parser.add_argument("--top-k", type=int, default=DEFAULT_TOP_K, help=f"候选校验上限，与阶段①一致（缺省 {DEFAULT_TOP_K}）")
    args = parser.parse_args(argv)

    if bool(args.subrules) == bool(args.config):
        return _print_error(
            "invalid_input",
            "必须且只能指定 --subrules（白板路径）或 --config（配置路径）之一",
        )

    mappings_raw, err = _load_json_file(args.mappings, "判定文件")
    if err is not None:
        return err
    try:
        mappings, events = _parse_mappings(mappings_raw)
    except ValueError as exc:
        return _print_error("invalid_input", f"mappings.json 契约不符: {exc}")

    input_path = Path(args.subrules or args.config)
    try:
        entities = load_entities(input_path)
    except ConfigIOError as exc:
        return _print_error(exc.code, exc.message)

    classification: Optional[dict] = None
    if args.subrules:
        missing = [
            flag
            for flag, value in (
                ("--classified", args.classified),
                ("--vendor", args.vendor),
                ("--product", args.product),
            )
            if not value
        ]
        if missing:
            return _print_error(
                "invalid_input",
                f"白板路径必须提供 {'、'.join(missing)}（厂商/产品用于入口规则与数据源字段）",
            )
        classification, err = _load_json_file(args.classified, "分类结果")
        if err is not None:
            return err
        if not isinstance(classification, dict):
            return _print_error("invalid_input", "分类结果必须是 JSON 对象")
        _, _, _, is_syslog_kv = detect_entry_format(classification)
        if is_syslog_kv and not classification.get("feature_identifier"):
            return _print_error(
                "invalid_input",
                "日志头+KV 格式的入口规则需要日志头正则（feature_identifier），"
                "当前分类产物未提供——该格式暂不支持，见 guide 约束与边界",
            )
        rules = collect_subrule_rules(entities)
    else:
        rules = collect_config_rules(entities)

    expected = collect_expected_fields(rules)

    try:
        catalog = standard_catalog.load_catalog()
    except (FileNotFoundError, ValueError) as exc:
        return _print_error("invalid_input", f"标准字段目录加载失败: {exc}")
    retriever = CandidateRetriever(catalog)

    # WS3 联动（票 #23，缺省关）：--candidates 给定时提取各字段的
    # source=agent 候选名，sanitize 对它们不按「候选外」降级
    agent_candidates: Optional[Dict[str, set]] = None
    value_priors: Optional[Dict[str, frozenset]] = None
    if args.candidates:
        candidates_raw, err = _load_json_file(args.candidates, "候选单")
        if err is not None:
            return err
        if not isinstance(candidates_raw, dict) or not isinstance(
            candidates_raw.get("fields"), list
        ):
            return _print_error(
                "invalid_input", "候选单须为 {fields: [...]} 对象（阶段①产物）"
            )
        agent_candidates = {
            str(field.get("field", "") or ""): {
                str(candidate.get("name", "") or "")
                for candidate in field.get("candidates") or []
                if isinstance(candidate, dict)
                and candidate.get("source") == "agent"
            }
            for field in candidates_raw["fields"]
            if isinstance(field, dict)
        }
        # 候选单 nomination 块携带开单传入检索的值先验（WS2 不对称修复：
        # 复检索带同一先验才能精确复现开单候选单——先验会改变 Top-10 成员）
        value_priors = {
            str(field.get("field", "") or ""): frozenset(
                field.get("nomination", {}).get("value_prior") or ()
            )
            for field in candidates_raw["fields"]
            if isinstance(field, dict)
            and field.get("nomination", {}).get("value_prior")
        }
    if value_priors is None:
        # 评审修复（票 #23 双轴 c2）：无候选单时按开单同口径重建值先验，
        # 非 WS3 路径的复检索同样与开单对齐。配置路径=配置预览值（与开单
        # 完全一致）；白板路径=自带样本（开单给过 --excel 时以 excel 画像
        # 为准，此处无法复现——已知限制，登记票面）。
        profiles = (
            _mc.build_config_profiles(rules)
            if args.config
            else _mc.build_sample_profiles(rules)
        )
        value_priors = {}
        for field, field_profiles in profiles.items():
            merged_values: List[Any] = []
            for profile in field_profiles:
                merged_values.extend(profile.get("values", {}))
            prior = detect_value_prior(merged_values)
            if prior:
                value_priors[field] = prior

    # 枚举短路（自动判定优先）→ sanitize → 合并
    auto = _enum_auto_decisions(expected, catalog)
    decisions, sanitize_report = sanitize_decisions(
        mappings, expected, catalog, retriever, args.top_k,
        agent_candidates=agent_candidates,
        value_priors=value_priors,
    )
    explicit_fields = {
        str(item.get("field", "") or "")
        for item in mappings
        if isinstance(item, dict)
    }
    overridden = sorted(field for field in auto if field in explicit_fields)
    decisions.update(auto)

    # 一对一占用裁决（既有映射恒赢 → 精确命中 → 相似度 → 原行序）
    occupants = collect_existing_occupants(entities, catalog)
    decisions, conflicts = resolve_occupancy_conflicts(
        decisions, expected, occupants, retriever, args.top_k,
        value_priors=value_priors,
    )
    matched = sum(1 for field in expected if decisions.get(field) is not None)

    if args.subrules:
        mapped = apply_decisions_to_subrules(entities, decisions, catalog)

        # 事件名称标注（判定写回之后；非法/缺失不写）
        rule_names = {str(entity.get("name", "") or "") for entity in entities}
        judgments, event_notes = _collect_event_judgments(events, rule_names)
        mapped = apply_event_fields_to_sub_rules(mapped, judgments)

        # 入口规则（本身不含字段映射）
        try:
            source_fields = RuleSourceFields(product=args.product, log_vendor=args.vendor)
        except ValueError as exc:
            return _print_error("invalid_input", str(exc))
        entry_rule = generate_entry_rule(
            classification, rule_source_fields=source_fields
        )

        base = _base_stem(input_path)
        mapped_output = skill_report.resolve_output(
            args.output, input_path, "mapped_subrules", base=base
        )
        entry_output = skill_report.resolve_output(
            args.entry_output, input_path, "entry_rules", base=base
        )
        # 最终产物落「用户工作目录」＝分类结果（最终产物）所在目录；
        # 白板子规则输入本身可能是临时目录里的中间产物，不能跟随
        final_dir = Path(args.classified).parent
        export_prefix = f"{args.vendor}{args.product}"
        written = skill_report.write_result(
            mapped, mapped_output, make_export=not args.no_export,
            kind="mappedconfig_subrules",
            export_path=final_dir
            / skill_report.download_filename(
                "mappedconfig_subrules", prefix=export_prefix
            ),
        )
        entry_written = skill_report.write_result(
            [entry_rule], entry_output, make_export=not args.no_export,
            kind="mappedconfig_mainrules",
            export_path=final_dir
            / skill_report.download_filename(
                "mappedconfig_mainrules", prefix=export_prefix
            ),
        )

        # 字段映射对应表（快照 xlsx，最终产物，用户工作目录）
        table_path = None
        if not args.no_export:
            detail_logtypes = [
                str(item.get("logtype", "") or "")
                for item in (classification.get("classification_details") or [])
                if isinstance(item, dict)
            ]
            table_path = skill_report.write_mapping_table(
                final_dir
                / skill_report.download_filename(
                    "mapping_table", prefix=export_prefix
                ),
                _build_mapping_table_sheets(
                    mapped, judgments, catalog, detail_logtypes
                ),
            )

        skip_note = (
            "没有待映射字段（全部已映射或属排除索引，既有映射保留）——"
            if not expected
            else ""
        )
        payload = {
            "status": "success",
            "message": (
                skip_note
                + f"待映射字段 {len(expected)} 个：匹配成功 {matched}、"
                f"未匹配 {len(expected) - matched}（枚举短路 {len(auto)} 个、"
                f"占用冲突 {len(conflicts)} 组）；事件标注 {len(judgments)} 条子规则；"
                f"入口规则已生成"
            ),
            "output": str(written["json_path"]),
            "export": str(written["export_path"]) if written["export_path"] else None,
            "entry_output": str(entry_written["json_path"]),
            "entry_export": str(entry_written["export_path"]) if entry_written["export_path"] else None,
            "mapping_table": str(table_path) if table_path else None,
            "field_count": len(expected),
            "matched": matched,
            "unmatched": len(expected) - matched,
            "enum_short_circuited": len(auto),
            "sanitized": sanitize_report,
            "enum_overridden": overridden,
            "conflicts": conflicts,
            "events": {"annotated": len(judgments), **event_notes},
        }
    else:
        updated = apply_decisions_to_config(entities, decisions, catalog)
        base = input_path.stem
        output = skill_report.resolve_output(
            args.output, input_path, "mapped_config", base=base
        )
        written = skill_report.write_result(
            updated, output, make_export=not args.no_export,
            kind="fieldmapped_config",
        )
        skip_note = (
            "没有待映射字段（全部已映射或属排除索引，既有映射保留）——"
            if not expected
            else ""
        )
        payload = {
            "status": "success",
            "message": (
                skip_note
                + f"待映射字段 {len(expected)} 个：匹配成功 {matched}、"
                f"未匹配 {len(expected) - matched}（枚举短路 {len(auto)} 个、"
                f"占用冲突 {len(conflicts)} 组）；既有映射保留不动"
            ),
            "output": str(written["json_path"]),
            "export": str(written["export_path"]) if written["export_path"] else None,
            "field_count": len(expected),
            "matched": matched,
            "unmatched": len(expected) - matched,
            "enum_short_circuited": len(auto),
            "sanitized": sanitize_report,
            "enum_overridden": overridden,
            "conflicts": conflicts,
        }

    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
