"""提名校验合并 - WS3 agent 提名通道的阶段②前置脚本（确定性）。

field-mapping 技能的 WS3 通道（票 #23）：阶段①（mapping_candidates.py
--nomination）产出带触发标记与目录摘要的候选单后，宿主 agent 为触发字段
提名 ≤3 个候选（nominations.json 契约见下）；本脚本做确定性校验与合并——

- ``resolve_standard_field`` 校验：目录外自造名 / 映射目标黑名单即拒；
- 与词法候选重名的去重（按解析后的标准名比对——抄英文名/别名同指
  一个标准字段时不得重复追加）；每字段至多 3 个合法新名，超限者记
  ``over_cap``（明细到名字，达限后仍遍历完提名）；
- 非触发字段（候选单无 nomination 块或 triggered=False）的提名跳过；
  候选单里不存在的字段裁剪（trimmed）；
- 合法提名以 ``source="agent"`` 追加在该字段候选列表尾部——**只补空不
  夺位**，词法候选原序保留；
- 产出候选单 v2（供 agent 最终判定与 mapping_finalize.py --candidates
  收口联动），stdout 报告全部计数与拒绝/去重/截断明细。

CLI 用法:
    python mapping_nominate.py --candidates <候选单.json>
                          --nominations <提名.json> [--output <候选单v2.json>]

nominations.json 契约（宿主 agent 语义层）:
    {"nominations": [{"field": "<原始字段名，与候选单逐字一致>",
                      "nominated": ["<中文系统属性名>", ...]}]}
    （裸数组视为纯提名列表；每字段至多 3 个，超出截断）

输出: 候选单 v2 JSON（缺省 <输入名>_合并后候选.json，中间产物，与候选单
同目录）+ stdout JSON 摘要（status / 计数 / 明细）。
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

from _shared import standard_catalog
from _shared.candidate_retrieval import (
    Candidate,
    merge_agent_candidates,
    resolve_standard_field,
)

from _shared.report import print_error as _print_error

#: 每字段接受的提名上限（票 #23：每字段提名 ≤3 候选）。
MAX_NOMINATIONS_PER_FIELD = 3


def parse_nominations(raw: Any) -> List[dict]:
    """提名 JSON → 提名列表；裸数组视为纯提名列表。"""
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        nominations = raw.get("nominations")
        if not isinstance(nominations, list):
            raise ValueError("nominations 必须是数组")
        return nominations
    raise ValueError("提名文件须为 {nominations: [...]} 对象或裸数组")


def merge_nomination_document(
    document: Dict[str, Any],
    raw_nominations: List[Any],
    catalog: standard_catalog.StandardFieldCatalog,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """把 agent 提名合并进候选单文档（原地不可变：返回新文档）。

    返回 ``(候选单 v2, 报告)``。只补空不夺位：每字段的词法候选原序保留
    为前缀，合法提名以 source=agent 追加尾部。
    """
    fields = {field["field"]: field for field in document.get("fields", [])}
    merged_document: Dict[str, Any] = {
        **document,
        "fields": [dict(field) for field in document.get("fields", [])],
    }
    merged_fields = {field["field"]: field for field in merged_document["fields"]}

    rejected: List[Dict[str, str]] = []
    deduped: List[Dict[str, str]] = []
    over_cap: List[str] = []
    skipped_not_triggered: List[str] = []
    trimmed: List[str] = []
    nominated_fields = 0

    for item in raw_nominations or []:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field", "") or "")
        names = [
            str(name).strip()
            for name in item.get("nominated") or []
            if str(name).strip()
        ]
        if field not in fields:
            trimmed.append(field)
            continue
        block = fields[field].get("nomination")
        if not block or not block.get("triggered"):
            skipped_not_triggered.append(field)
            continue
        if not names:
            continue
        nominated_fields += 1
        lexical = fields[field].get("candidates", [])
        lexical_candidates = [
            Candidate(
                name=c["name"],
                score=c["score"],
                field_name=c["field_name"],
                by_stripped=c.get("by_stripped", ""),
                exact=False,
                object=c["object"],
                data_type=c["type"],
                description=c["description"],
                enum_whitelist=tuple(c.get("enum_whitelist", [])),
                source=c.get("source", "lexical"),
            )
            for c in lexical
        ]
        merged, report = merge_agent_candidates(
            lexical_candidates, names, catalog, cap=MAX_NOMINATIONS_PER_FIELD
        )
        for name in report["rejected"]:
            rejected.append({"field": field, "name": name})
        for name in report["deduped"]:
            deduped.append({"field": field, "name": name})
        # 超限明细来自合并层（达 cap 后仍遍历完提名：合法新名进 over_cap，
        # 后续拒绝/去重照常报告）——名额算在「合法提名」上，无效名不占位
        for name in report["over_cap"]:
            over_cap.append({"field": field, "name": name})
        merged_fields[field]["candidates"] = [c.as_dict() for c in merged]

    report = {
        "field_count": len(fields),
        "nominated_fields": nominated_fields,
        "rejected": rejected,
        "deduped": deduped,
        "over_cap": over_cap,
        "skipped_not_triggered": skipped_not_triggered,
        "trimmed": trimmed,
    }
    return merged_document, report


def _load_json(path: str, what: str):
    file_path = Path(path)
    if not file_path.is_file():
        return None, _print_error("input_required", f"找不到{what}: {file_path}")
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return None, _print_error("invalid_input", f"{what}不是合法 JSON: {exc}")
    return data, None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mapping_nominate.py",
        description=(
            "提名校验合并：agent 提名 → 确定性校验 → source=agent 追加进候选单"
            "（WS3 提名通道，只补空不夺位）"
        ),
    )
    parser.add_argument(
        "--candidates", required=True,
        help="阶段①候选单 JSON 路径（--nomination 开单产物）",
    )
    parser.add_argument(
        "--nominations", required=True,
        help="宿主 agent 提名 JSON 路径（{nominations: [{field, nominated}]} 或裸数组）",
    )
    parser.add_argument(
        "--output", "-o", default=None,
        help="候选单 v2 JSON 输出路径（缺省 <输入名>_合并后候选.json）",
    )
    args = parser.parse_args(argv)

    document, err = _load_json(args.candidates, "候选单")
    if err is not None:
        return err
    if not isinstance(document, dict) or not isinstance(
        document.get("fields"), list
    ):
        return _print_error(
            "invalid_input", "候选单须为 {fields: [...]} 对象（阶段① --nomination 产物）"
        )

    raw, err = _load_json(args.nominations, "提名文件")
    if err is not None:
        return err
    try:
        nominations = parse_nominations(raw)
    except ValueError as exc:
        return _print_error("invalid_input", f"提名契约不符: {exc}")

    try:
        catalog = standard_catalog.load_catalog()
    except (FileNotFoundError, ValueError) as exc:
        return _print_error("invalid_input", f"标准字段目录加载失败: {exc}")

    merged_document, report = merge_nomination_document(
        document, nominations, catalog
    )

    input_path = Path(args.candidates)
    output = (
        Path(args.output)
        if args.output
        else input_path.with_name(input_path.stem + "_合并后候选.json")
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(merged_document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    accepted_total = sum(
        1
        for field in merged_document["fields"]
        for candidate in field.get("candidates", [])
        if candidate.get("source") == "agent"
    )
    payload = {
        "status": "success",
        "message": (
            f"提名合并完成：提名字段 {report['nominated_fields']} 个，"
            f"追加 agent 候选 {accepted_total} 条（拒绝 {len(report['rejected'])}、"
            f"去重 {len(report['deduped'])}、截断 {len(report['over_cap'])}、"
            f"跳过未触发 {len(report['skipped_not_triggered'])}、"
            f"裁剪 {len(report['trimmed'])}）——只补空不夺位"
        ),
        "output": str(output),
        **report,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
