"""回溯对比实验 - 量化「离线化砍掉 embedding 检索损失多少召回」（WS0 附带实验）。

数据来源（工作台时代留档，含当年 embedding 检索 Top3 快照列）::

    D:\\Agent\\agent_design\\toolswithagent\\archive\\testdata\\logtype\\测试结果回溯\\
        202606\\20260629\\字段映射_20260629_154421.xlsx（449 行）

实验设计：对表中「匹配成功」且标准字段在当前目录可解析的行——
- 当年 embedding 检索：答案是否出现在「检索候选top3」快照列（hit@3）；
- 当前纯词法检索：同一批原始字段跑 CandidateRetriever，答案 hit@3 / hit@10。
两者之差即离线化（砍 embedding 层）的召回损失量级。

用法（在仓库根运行，结果记录在 README「回溯实验」一节）::

    python tests/data/field_mapping_eval/analyze_retrospective.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SKILL_ROOT = REPO_ROOT / "skills" / "parser-skills"
if str(SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(SKILL_ROOT))

from openpyxl import load_workbook  # noqa: E402

from _shared.candidate_retrieval import CandidateRetriever  # noqa: E402
from _shared import standard_catalog  # noqa: E402

RETROSPECTIVE_XLSX = Path(
    r"D:\Agent\agent_design\toolswithagent\archive\testdata\logtype"
    r"\测试结果回溯\202606\20260629\字段映射_20260629_154421.xlsx"
)

#: 快照列形如「应用版本(0.84) / 应用名(0.82) / 应用类(0.8)」——取括号前的名。
_SNAPSHOT_NAME_RE = re.compile(r"([^\s(]+)\(")


def _snapshot_names(cell: str) -> list:
    return _SNAPSHOT_NAME_RE.findall(str(cell or ""))


def main() -> int:
    if not RETROSPECTIVE_XLSX.is_file():
        print(f"找不到回溯表格: {RETROSPECTIVE_XLSX}", file=sys.stderr)
        return 1

    workbook = load_workbook(RETROSPECTIVE_XLSX, read_only=True)
    sheet = workbook.worksheets[0]
    rows = list(sheet.iter_rows(values_only=True))
    workbook.close()

    header = [str(c) if c is not None else "" for c in rows[0]]
    col = {name: position for position, name in enumerate(header)}

    catalog = standard_catalog.load_catalog()
    retriever = CandidateRetriever(catalog)

    total = embedded_hit3 = lexical_hit3 = lexical_hit10 = resolvable = 0
    drifted = 0
    lexical_recovered = []  # embedding 时代没进 Top3、词法反而进 Top10 的行

    for row in rows[1:]:
        status = str(row[col["匹配状态"]] or "")
        answer_zh = str(row[col["标准字段"]] or "").strip()
        raw_field = str(row[col["原始字段"]] or "").strip()
        if status != "匹配成功" or not answer_zh or not raw_field:
            continue
        record = catalog.lookup(answer_zh)
        if record is None:
            drifted += 1
            continue
        resolvable += 1
        target = record.system_property_name

        total += 1
        snapshot = _snapshot_names(row[col["检索候选top3"]])
        embedded_hit = target in snapshot
        candidates = retriever.retrieve(raw_field, 10)
        names = [c.name for c in candidates]
        rank = next(
            (i for i, name in enumerate(names, start=1) if name == target), None
        )
        embedded_hit3 += embedded_hit
        lexical_hit3 += rank is not None and rank <= 3
        lexical_hit10 += rank is not None
        if not embedded_hit and rank is not None:
            lexical_recovered.append(
                {"field": raw_field, "answer": target, "rank": rank}
            )

    payload = {
        "status": "success",
        "message": "回溯对比完成（详见 README「回溯实验」）",
        "resolvable_rows": resolvable,
        "drifted_rows": drifted,
        "embedding_hit3_rate": round(embedded_hit3 / total, 4) if total else None,
        "lexical_hit3_rate": round(lexical_hit3 / total, 4) if total else None,
        "lexical_hit10_rate": round(lexical_hit10 / total, 4) if total else None,
        "lexical_only_recovered_count": len(lexical_recovered),
        "lexical_only_recovered_sample": lexical_recovered[:10],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
