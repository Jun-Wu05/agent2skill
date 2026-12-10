"""检索评测 - 字段映射候选检索的考试卷打分（P@K / MRR / 覆盖率 / 逐字段报告）。

field-mapping 技能的评测工具（WS0 门禁）：读取考试卷 annotations.jsonl（构建器
见 tests/data/field_mapping_eval/build_annotations.py），对候选检索器
（_shared/candidate_retrieval.py）打分，产出回归门禁用的基线指标。

考卷结构（双题型 + 目录自检）：
- B 卷（无歧义检索层）：答案在目录可解析、且该字段名在全部映射对中答案唯一
  的字段——每字段一次检索，答案须进 Top-K；
- C 卷（一词多义）：同名字段跨上下文有多个答案——检索层量的是「召回上限」
  （每个 (字段, 答案) 组合里答案是否在 Top-K），上下文消歧由链路负责；
- A 卷（目录构造）：对目录每个字段用其英文名自检——字段自身须以精确层命中
  rank 1，守住四路查找索引与别名桥接不被破坏；
- 覆盖率：答案在当前目录解析不到的映射对（目录代差）不计分、单独报数。

CLI 用法:
    python eval_retrieval.py --annotations <annotations.jsonl>
                             [--top-k 10] [--report <报告.json>]
                             [--baseline-out <baseline_metrics.json>]
                             [--gate-sample 80 --catalog-sample 20 --gate-seed 20261208]

输出: stdout JSON 摘要（status / message / 指标）；--report 写逐字段明细
（字段 / 答案 / 名次 / Top5 候选）；--baseline-out 同时落盘门禁基线
（全量指标 + 种子抽样门禁指标，供 tests/test_candidate_retrieval_eval.py 断言：
指标只许升不许降——棘轮式回归门禁）。

门禁抽样口径：样本从考试卷全部唯一字段名（与目录无关）里种子抽样，词表/目录
演进后同一种子抽到同一批字段；资产目录改动后应重跑评测并更新基线。
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_SKILLS_ROOT = Path(__file__).resolve().parents[2]
if str(_SKILLS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILLS_ROOT))

from _shared import standard_catalog  # noqa: E402
from _shared.candidate_retrieval import (  # noqa: E402
    DEFAULT_TOP_K,
    CandidateRetriever,
    detect_value_prior,
)

from _shared.report import print_error as _print_error

#: 门禁抽样的缺省种子与样本量（确定性抽样，测试与基线共用）。
#: 样本量 300 的标定依据（80 题噪声误杀问题）见票 #25 步骤② 收口与
#: tests/data/field_mapping_eval/README.md 门禁抽样口径节。
DEFAULT_GATE_SEED = 20261208
DEFAULT_GATE_SAMPLE = 300
DEFAULT_CATALOG_SAMPLE = 20


# ---------------------------------------------------------------------------
# 考卷加载与答案解析
# ---------------------------------------------------------------------------


def load_annotations(path: Path) -> List[dict]:
    """读考试卷 JSONL（每行一条映射对）。"""
    records: List[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def resolve_answers(
    annotations: List[dict], catalog: standard_catalog.StandardFieldCatalog
) -> Dict[str, Optional[str]]:
    """答案英文名 → 中文系统属性名（目录解析不到记 None，评测时按漂移排除）。"""
    resolved: Dict[str, Optional[str]] = {}
    for record in annotations:
        answer = record["answer"]
        if answer not in resolved:
            entry = catalog.lookup(answer)
            resolved[answer] = entry.system_property_name if entry else None
    return resolved


def answers_by_field(annotations: List[dict]) -> Dict[str, set]:
    """字段名 → 全量答案集合（含漂移答案，歧义标记用全量口径）。"""
    grouped: Dict[str, set] = {}
    for record in annotations:
        grouped.setdefault(record["field"], set()).add(record["answer"])
    return grouped


def build_value_priors(annotations: List[dict]) -> Dict[str, frozenset]:
    """考试卷映射对的 values → 字段级值先验（WS2，票 #24）。

    每字段合并全部映射对携带的预览值后跑 ``detect_value_prior``；无 values
    的旧格式考试卷返回空 dict（等价于不启用先验）。评测缺省启用先验——
    与生产接线（mapping_candidates 开单时传先验）口径一致；测名字-only
    基线用 ``--no-value-prior``。
    """
    field_values: Dict[str, List[str]] = {}
    for record in annotations:
        values = record.get("values") or []
        if values:
            field_values.setdefault(record["field"], []).extend(
                str(value) for value in values
            )
    priors: Dict[str, frozenset] = {}
    for name, values in field_values.items():
        prior = detect_value_prior(values)
        if prior:
            priors[name] = prior
    return priors


# ---------------------------------------------------------------------------
# 指标计算
# ---------------------------------------------------------------------------


def _rank_of(candidates: List[Any], target_name: str) -> Optional[int]:
    """目标标准字段在候选列表中的名次（1-based；不在场返回 None）。"""
    for position, candidate in enumerate(candidates, start=1):
        if candidate.name == target_name:
            return position
    return None


def _metrics(ranks: List[Optional[int]], top_k: int) -> Dict[str, Any]:
    """名次列表 → P@1 / P@K / MRR / 名次分桶。"""
    total = len(ranks)
    if total == 0:
        return {"queries": 0, "p1": None, "p_at_k": None, "mrr": None, "buckets": {}}
    hits = [r for r in ranks if r is not None]
    buckets = {
        "rank_1": sum(1 for r in ranks if r == 1),
        "rank_2_3": sum(1 for r in ranks if r is not None and 2 <= r <= 3),
        "rank_4_10": sum(1 for r in ranks if r is not None and 4 <= r <= top_k),
        "miss": sum(1 for r in ranks if r is None),
    }
    return {
        "queries": total,
        "p1": round(sum(1 for r in ranks if r == 1) / total, 4),
        "p_at_k": round(len(hits) / total, 4),
        "mrr": round(sum(1.0 / r for r in hits) / total, 4),
        "buckets": buckets,
    }


def catalog_self_failures(
    retriever: CandidateRetriever,
    catalog: standard_catalog.StandardFieldCatalog,
    top_k: int,
    field_names: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """A 卷：目录字段英文名自检（rank 1 = 精确层命中自身）。

    field_names 给定时只检该子集（门禁抽样用）。
    """
    failures: List[dict] = []
    total = 0
    wanted = set(field_names) if field_names is not None else None
    for field in catalog.fields:
        if field.system_property_name in (
            standard_catalog.MAPPING_EXCLUDED_STANDARD_FIELDS
        ):
            continue
        if wanted is not None and field.field_name not in wanted:
            continue
        total += 1
        candidates = retriever.retrieve(field.field_name, top_k)
        rank = _rank_of(candidates, field.system_property_name)
        if rank != 1:
            failures.append(
                {
                    "field_name": field.field_name,
                    "answer_name": field.system_property_name,
                    "rank": rank,
                    "top3": [c.name for c in candidates[:3]],
                }
            )
    return {
        "fields": total,
        "rank1": total - len(failures),
        "rank1_rate": round((total - len(failures)) / total, 4) if total else None,
        "failures": failures,
    }


def evaluate_retrieval(
    annotations: List[dict],
    catalog: standard_catalog.StandardFieldCatalog,
    top_k: int = DEFAULT_TOP_K,
    sample_fields: Optional[List[str]] = None,
    catalog_sample: Optional[List[str]] = None,
    use_value_prior: bool = True,
) -> Dict[str, Any]:
    """跑评测，返回指标与逐字段明细。

    sample_fields 给定时只对该字段名子集做 B/C 卷（门禁抽样用）；
    catalog_sample 给定时 A 卷只检该英文名子集。覆盖率不受抽样影响。
    use_value_prior 缺省 True：按考试卷 values 构建字段级值先验并传入
    检索（与生产口径一致）；False 测名字-only 行为。
    """
    retriever = CandidateRetriever(catalog)
    priors = build_value_priors(annotations) if use_value_prior else {}
    resolved = resolve_answers(annotations, catalog)
    grouped = answers_by_field(annotations)

    # 覆盖率：漂移对不计分
    drifted_pairs = sum(
        1 for record in annotations if resolved[record["answer"]] is None
    )

    unambiguous_names = sorted(
        name
        for name, answers in grouped.items()
        if len(answers) == 1 and resolved[next(iter(answers))] is not None
    )
    ambiguous_names = sorted(
        name
        for name, answers in grouped.items()
        if len(answers) > 1 and any(resolved[a] for a in answers)
    )
    if sample_fields is not None:
        allowed = set(sample_fields)
        unambiguous_names = [n for n in unambiguous_names if n in allowed]
        ambiguous_names = [n for n in ambiguous_names if n in allowed]

    details: List[dict] = []
    b_ranks: List[Optional[int]] = []
    for name in unambiguous_names:
        answer = next(iter(grouped[name]))
        candidates = retriever.retrieve(
            name, top_k, value_prior=priors.get(name) or None
        )
        rank = _rank_of(candidates, resolved[answer])
        b_ranks.append(rank)
        details.append(
            {
                "section": "B",
                "field": name,
                "answer": answer,
                "answer_name": resolved[answer],
                "rank": rank,
                "top5": [c.name for c in candidates[:5]],
            }
        )

    c_ranks: List[Optional[int]] = []
    for name in ambiguous_names:
        candidates = retriever.retrieve(
            name, top_k, value_prior=priors.get(name) or None
        )
        for answer in sorted(grouped[name]):
            answer_name = resolved[answer]
            if answer_name is None:
                continue  # 漂移答案不计分
            rank = _rank_of(candidates, answer_name)
            c_ranks.append(rank)
            details.append(
                {
                    "section": "C",
                    "field": name,
                    "answer": answer,
                    "answer_name": answer_name,
                    "rank": rank,
                    "top5": [c.name for c in candidates[:5]],
                }
            )

    return {
        "top_k": top_k,
        "coverage": {
            "pair_count": len(annotations),
            "drifted_pairs": drifted_pairs,
            "drifted_ratio": round(drifted_pairs / len(annotations), 4)
            if annotations
            else None,
            "note": "答案在当前目录解析不到的映射对不计分（目录代差，单独报数）",
        },
        "unambiguous": _metrics(b_ranks, top_k),
        "ambiguous": _metrics(c_ranks, top_k),
        "catalog_self": catalog_self_failures(
            retriever, catalog, top_k, catalog_sample
        ),
        "details": details,
    }


def gate_metrics(
    annotations: List[dict],
    catalog: standard_catalog.StandardFieldCatalog,
    top_k: int,
    seed: int,
    sample: int,
    catalog_sample: int,
    use_value_prior: bool = True,
) -> Dict[str, Any]:
    """种子抽样的门禁指标（与测试共用同一抽样口径，确定性）。

    抽样池是考试卷全部唯一字段名（与目录无关）；目录字段的 A 卷抽样独立
    取种子（seed+1），lookup 自检全量跑（廉价，毫秒级）。use_value_prior
    缺省 True（与生产口径一致，见 build_value_priors）。
    """
    grouped = answers_by_field(annotations)
    pool = sorted(grouped)
    rng = random.Random(seed)
    sampled = pool if len(pool) <= sample else rng.sample(pool, sample)

    retriever = CandidateRetriever(catalog)
    catalog_names = [
        field.field_name
        for field in catalog.fields
        if field.system_property_name
        not in standard_catalog.MAPPING_EXCLUDED_STANDARD_FIELDS
    ]
    rng_catalog = random.Random(seed + 1)
    catalog_sampled = (
        catalog_names
        if len(catalog_names) <= catalog_sample
        else rng_catalog.sample(catalog_names, catalog_sample)
    )

    # lookup 自检（全量、廉价）：字段英文名 lookup 须解析到自身
    lookup_failures = [
        field.field_name
        for field in catalog.fields
        if field.system_property_name
        not in standard_catalog.MAPPING_EXCLUDED_STANDARD_FIELDS
        and catalog.lookup(field.field_name) is not field
    ]

    result = evaluate_retrieval(
        annotations, catalog, top_k, sample_fields=sampled,
        catalog_sample=catalog_sampled, use_value_prior=use_value_prior,
    )
    return {
        "seed": seed,
        "pool_size": len(pool),
        "sample_size": len(sampled),
        "catalog_sample_size": len(catalog_sampled),
        "unambiguous": {
            "p_at_k": result["unambiguous"]["p_at_k"],
            "mrr": result["unambiguous"]["mrr"],
        },
        "ambiguous": {
            "p_at_k": result["ambiguous"]["p_at_k"],
            "mrr": result["ambiguous"]["mrr"],
        },
        "catalog_self": {
            "sample_rank1_rate": result["catalog_self"]["rank1_rate"],
        },
        "lookup_self_failures": lookup_failures,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval_retrieval.py",
        description="检索评测：考试卷打分（P@K / MRR / 覆盖率 / 逐字段报告，WS0 门禁工具）",
    )
    parser.add_argument("--annotations", required=True, help="考试卷 annotations.jsonl 路径")
    parser.add_argument(
        "--top-k", type=int, default=DEFAULT_TOP_K,
        help=f"每字段候选数上限（缺省 {DEFAULT_TOP_K}）",
    )
    parser.add_argument("--report", default=None, help="逐字段明细 JSON 输出路径（可选）")
    parser.add_argument(
        "--baseline-out", default=None,
        help="门禁基线 baseline_metrics.json 输出路径（可选，含全量与抽样门禁指标）",
    )
    parser.add_argument(
        "--gate-sample", type=int, default=DEFAULT_GATE_SAMPLE,
        help=f"B/C 卷门禁抽样样本量（缺省 {DEFAULT_GATE_SAMPLE}）",
    )
    parser.add_argument(
        "--catalog-sample", type=int, default=DEFAULT_CATALOG_SAMPLE,
        help=f"A 卷门禁抽样样本量（缺省 {DEFAULT_CATALOG_SAMPLE}）",
    )
    parser.add_argument(
        "--gate-seed", type=int, default=DEFAULT_GATE_SEED,
        help=f"门禁抽样种子（缺省 {DEFAULT_GATE_SEED}）",
    )
    parser.add_argument(
        "--no-value-prior", action="store_true",
        help="关闭值先验（测名字-only 基线；缺省启用，与生产口径一致）",
    )
    args = parser.parse_args(argv)

    annotations_path = Path(args.annotations)
    if not annotations_path.is_file():
        return _print_error(
            "input_required", f"找不到考试卷: {annotations_path}"
        )
    try:
        annotations = load_annotations(annotations_path)
    except json.JSONDecodeError as exc:
        return _print_error("invalid_input", f"考试卷不是合法 JSONL: {exc}")

    try:
        catalog = standard_catalog.load_catalog()
    except (FileNotFoundError, ValueError) as exc:
        return _print_error("invalid_input", f"标准字段目录加载失败: {exc}")

    result = evaluate_retrieval(
        annotations, catalog, args.top_k, use_value_prior=not args.no_value_prior
    )
    details = result.pop("details")
    a_failures = result["catalog_self"].pop("failures")

    gate = gate_metrics(
        annotations, catalog, args.top_k, args.gate_seed,
        args.gate_sample, args.catalog_sample,
        use_value_prior=not args.no_value_prior,
    )

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(
                {
                    **result,
                    "catalog_self": {**result["catalog_self"], "failures": a_failures},
                    "details": details,
                },
                ensure_ascii=False, indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    if args.baseline_out:
        baseline = {
            "top_k": args.top_k,
            "gate": gate,
            "full": {
                "coverage": result["coverage"],
                "unambiguous": result["unambiguous"],
                "ambiguous": result["ambiguous"],
                "catalog_self": result["catalog_self"],
                "catalog_self_failure_count": len(a_failures),
            },
        }
        baseline_path = Path(args.baseline_out)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(
            json.dumps(baseline, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    payload = {
        "status": "success",
        "message": (
            f"覆盖率 漂移 {result['coverage']['drifted_pairs']}/"
            f"{result['coverage']['pair_count']}；"
            f"B卷(无歧义) P@{args.top_k}={result['unambiguous']['p_at_k']} "
            f"MRR={result['unambiguous']['mrr']}；"
            f"C卷(一词多义) P@{args.top_k}={result['ambiguous']['p_at_k']}；"
            f"A卷(目录自检) rank1率={result['catalog_self']['rank1_rate']}"
        ),
        "coverage": result["coverage"],
        "unambiguous": result["unambiguous"],
        "ambiguous": result["ambiguous"],
        "catalog_self": result["catalog_self"],
        "catalog_self_failure_count": len(a_failures),
        "gate": gate,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
