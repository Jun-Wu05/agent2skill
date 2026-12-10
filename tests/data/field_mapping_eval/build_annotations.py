"""构建字段映射评测考试卷（annotations.jsonl）——WS0 数据构建器。

数据来源（工作台时代沉淀的 7 份已映射配置，用户确认为标准答案）::

    D:\\Agent\\agent_design\\toolswithagent\\archive\\testdata\\标准字段测试数据\\data\\
        EDR待测试数据.txt / IPS待提取数据.txt / NDR待测试数据.txt /
        NDR待测试数据2.txt / waf待提取数据.txt / 抗ddos待提取数据.txt / 防火墙待提取数据.txt

抽取规则：
- 每份配置为 mapping entities 的 JSON 数组（Base64 txt，经 load_entities 解码）；
- 每个实体的 normalize[] 里 ``index``（原始字段）非空且 ``field``（标准字段英文别名）
  非空的条目为一条映射对；``field`` 为空的条目是故意留白，不进考试卷；
- 每条映射对附带 ``values``：该条目 normalize[].result 预览值（去重、每值截断
  64 字符、至多 10 个）——供评测端 ``build_value_priors`` 做值类型探测（WS2
  值先验，票 #24）；探测只用值形态，截断不影响 IP/整数匹配；
- 一词多义标记（ambiguous）按字段名在全量映射对中的答案集合计算：集合大小 >1
  即一词多义（检索层考题只用无歧义子集，上下文协同考题用一词多义子集）；
- 答案能否在当前目录解析（resolvable）不在构建时判定——目录会演进，评测时
  实时解析并单报「目录漂移」覆盖率。

用法（在仓库根运行）::

    python tests/data/field_mapping_eval/build_annotations.py

输出：同目录 annotations.jsonl（每行一条映射对，稳定排序，可复现）。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SKILL_ROOT = REPO_ROOT / "skills" / "parser-skills"
if str(SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(SKILL_ROOT))

from _shared.config_io import load_entities  # noqa: E402

#: 真题配置目录（工作台时代标准数据）。
SOURCE_DIR = Path(
    r"D:\Agent\agent_design\toolswithagent\archive\testdata\标准字段测试数据\data"
)

OUTPUT_PATH = Path(__file__).resolve().parent / "annotations.jsonl"


#: 每条映射对附带的预览值上限与单值截断长度（探测只用值形态，见模块 docstring）。
_MAX_PAIR_VALUES = 10
_MAX_VALUE_LENGTH = 64


def _entry_values(entry: dict) -> list[str]:
    """normalize 条目的 result 预览值：去重、截断、限量（保序确定性）。"""
    values: list[str] = []
    seen: set[str] = set()
    for value in entry.get("result") or []:
        text = str(value).strip()[:_MAX_VALUE_LENGTH]
        if text and text not in seen:
            seen.add(text)
            values.append(text)
        if len(values) >= _MAX_PAIR_VALUES:
            break
    return values


def build_pairs(source_dir: Path) -> list[dict]:
    """扫描全部配置，产出按（来源, 子规则, 原始字段）稳定排序的映射对列表。"""
    pairs: list[dict] = []
    for path in sorted(source_dir.glob("*.txt")):
        for entity in load_entities(path):
            context = str(entity.get("name") or "")
            for entry in entity.get("normalize") or []:
                if not isinstance(entry, dict):
                    continue
                field = str(entry.get("index") or "").strip()
                answer = str(entry.get("field") or "").strip()
                if field and answer:
                    pairs.append(
                        {
                            "field": field,
                            "answer": answer,
                            "context": context,
                            "source": path.name,
                            "values": _entry_values(entry),
                        }
                    )
    pairs.sort(key=lambda p: (p["source"], p["context"], p["field"], p["answer"]))
    # 同键去重（同子规则同字段同答案只留一条，预览值合并保序限量）
    deduped: list[dict] = []
    by_key: dict[tuple, dict] = {}
    for pair in pairs:
        key = (pair["source"], pair["context"], pair["field"], pair["answer"])
        if key in by_key:
            existing = by_key[key]
            for value in pair["values"]:
                if (
                    value not in existing["values"]
                    and len(existing["values"]) < _MAX_PAIR_VALUES
                ):
                    existing["values"].append(value)
            continue
        by_key[key] = pair
        deduped.append(pair)
    return deduped


def main() -> int:
    if not SOURCE_DIR.is_dir():
        print(f"找不到真题目录: {SOURCE_DIR}", file=sys.stderr)
        return 1
    pairs = build_pairs(SOURCE_DIR)

    answers_by_field: dict[str, set[str]] = {}
    for pair in pairs:
        answers_by_field.setdefault(pair["field"], set()).add(pair["answer"])

    lines = []
    for pair in pairs:
        record = dict(pair)
        record["ambiguous"] = len(answers_by_field[pair["field"]]) > 1
        lines.append(json.dumps(record, ensure_ascii=False))

    OUTPUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    unique_fields = len(answers_by_field)
    ambiguous_fields = sum(1 for v in answers_by_field.values() if len(v) > 1)
    print(
        json.dumps(
            {
                "status": "success",
                "message": (
                    f"映射对 {len(pairs)} 条入库；唯一原始字段 {unique_fields}；"
                    f"一词多义字段 {ambiguous_fields}"
                ),
                "output": str(OUTPUT_PATH),
                "pair_count": len(pairs),
                "unique_field_count": unique_fields,
                "ambiguous_field_count": ambiguous_fields,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
