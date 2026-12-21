"""candidate_retrieval 评测门禁测试（WS0 回归门禁，棘轮式）。

接缝：field-mapping/scripts/eval_retrieval.py 的公开函数——load_annotations /
gate_metrics，以及考试卷与基线数据文件（tests/data/field_mapping_eval/）。

门禁语义：种子抽样的 B/C 卷指标（P@10 / MRR）与 A 卷抽样自检率**不得低于**
baseline_metrics.json 记录的基线值；lookup 自检（全量、廉价）失败集合必须与
基线完全一致。检索行为改进后重跑
``eval_retrieval.py --annotations ... --baseline-out ...`` 更新基线——
基线值只许升不许降（棘轮）。抽样种子/样本量从基线文件读取，基线再生成时
测试口径自动跟随。
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (
    str(ROOT),
    str(ROOT / "skills" / "parser-skills"),
    str(ROOT / "skills" / "parser-skills" / "field-mapping" / "scripts"),
    str(ROOT / "tests"),
):
    if path not in sys.path:
        sys.path.insert(0, path)

import eval_retrieval as er  # noqa: E402
from _shared import standard_catalog  # noqa: E402

DATA_DIR = ROOT / "tests" / "data" / "field_mapping_eval"
ANNOTATIONS_PATH = DATA_DIR / "annotations.jsonl"
BASELINE_PATH = DATA_DIR / "baseline_metrics.json"
NOMINATIONS_PATH = DATA_DIR / "nominations_recording.json"


def _load_baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


class AnnotationsIdentityTest(unittest.TestCase):
    """考试卷身份校验：冻结数据集的规模与双题型口径不被无声改动。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.annotations = er.load_annotations(ANNOTATIONS_PATH)

    def test_pair_count(self) -> None:
        self.assertEqual(len(self.annotations), 6982)

    def test_unique_and_ambiguous_fields(self) -> None:
        grouped = er.answers_by_field(self.annotations)
        self.assertEqual(len(grouped), 1646)
        ambiguous = sum(1 for answers in grouped.values() if len(answers) > 1)
        self.assertEqual(ambiguous, 195)

    def test_record_shape(self) -> None:
        for record in self.annotations:
            self.assertIn("field", record)
            self.assertIn("answer", record)
            self.assertIn("context", record)
            self.assertIn("source", record)
            self.assertIn("ambiguous", record)


class EvalGateTest(unittest.TestCase):
    """棘轮门禁：抽样指标不得低于基线，lookup 自检失败集合不得扩大。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.baseline = _load_baseline()
        cls.annotations = er.load_annotations(ANNOTATIONS_PATH)
        cls.catalog = standard_catalog.load_catalog()
        gate_cfg = cls.baseline["gate"]
        cls.gate = er.gate_metrics(
            cls.annotations,
            cls.catalog,
            top_k=cls.baseline["top_k"],
            seed=gate_cfg["seed"],
            sample=gate_cfg["sample_size"],
            catalog_sample=gate_cfg["catalog_sample_size"],
        )

    def test_gate_no_regression(self) -> None:
        baseline_gate = self.baseline["gate"]
        for section in ("unambiguous", "ambiguous"):
            for metric in ("p_at_k", "mrr"):
                self.assertGreaterEqual(
                    self.gate[section][metric],
                    baseline_gate[section][metric],
                    msg=(
                        f"{section}.{metric} 回退："
                        f"{self.gate[section][metric]} < 基线 {baseline_gate[section][metric]}"
                    ),
                )
        self.assertGreaterEqual(
            self.gate["catalog_self"]["sample_rank1_rate"],
            baseline_gate["catalog_self"]["sample_rank1_rate"],
            msg="A 卷抽样自检率回退",
        )

    def test_lookup_self_failures_frozen(self) -> None:
        self.assertEqual(
            self.gate["lookup_self_failures"],
            self.baseline["gate"]["lookup_self_failures"],
            msg="lookup 自检失败集合与基线不一致（索引完整性被破坏）",
        )

    def test_known_case_useragent(self) -> None:
        """userAgent 实证修复存档：正解「HTTP用户代理」须以 rank1 返回（WS1）。

        修复前正解被 user_* 家族压出 Top-30（expansion 输出不归一，见票 #25）；
        WS1 三步合入后 userAgent→rank1，本用例锁定该用户实证过的案例不回归
        （评审收尾：验收句中的 rank1 由本断言守卫）。不受抽样口径影响。
        """
        retriever = er.CandidateRetriever(self.catalog)
        candidates = retriever.retrieve("userAgent", 10)
        rank = er._rank_of(candidates, "HTTP用户代理")
        self.assertEqual(
            rank, 1, msg="userAgent 正解不再是 rank1（WS1 修复回归）"
        )


class ValuePriorEvalTest(unittest.TestCase):
    """WS2 值先验评测口径：考试卷 values → 字段级先验 → 传参检索。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.annotations = er.load_annotations(ANNOTATIONS_PATH)
        cls.catalog = standard_catalog.load_catalog()

    def test_build_value_priors_from_exam_values(self) -> None:
        priors = er.build_value_priors(self.annotations)
        self.assertTrue(priors, msg="考试卷携带 values，先验不应为空")
        # 标定存档案例：client_port 预览值全为数字 → 数值先验
        self.assertEqual(
            priors.get("client_port"),
            frozenset({"整型", "长整型", "浮点数"}),
        )
        self.assertEqual(priors.get("src"), frozenset({"IP"}))

    def test_known_case_client_port(self) -> None:
        """WS2 实证修复存档：数值先验须把「源端口」召回进 Top-10。

        标定记录（票 #24）：client_port 无先验时正解被字符型候选压出
        Top-10（rank>10），值先验同重叠数组内整型候选提前后回榜 rank7。
        """
        priors = er.build_value_priors(self.annotations)
        retriever = er.CandidateRetriever(self.catalog)
        without = retriever.retrieve("client_port", 10)
        self.assertNotIn("源端口", [c.name for c in without])
        with_prior = retriever.retrieve(
            "client_port", 10, priors.get("client_port")
        )
        self.assertIn("源端口", [c.name for c in with_prior])

    def test_value_prior_off_matches_name_only(self) -> None:
        """use_value_prior=False 时评测口径与名字-only 一致（缺省关闭守卫）。"""
        subset = [r for r in self.annotations if r["field"] == "client_port"]
        self.assertTrue(subset)
        result_off = er.evaluate_retrieval(
            subset, self.catalog, 10, use_value_prior=False
        )
        for detail in result_off["details"]:
            if detail["section"] == "B" and detail["field"] == "client_port":
                self.assertIsNone(
                    detail["rank"],
                    msg="关先验时 client_port 正解不应进 Top-10（名字-only 口径）",
                )
                return
        self.fail("client_port 未出现在 B 卷明细中")


class NominationReplayTest(unittest.TestCase):
    """WS3 提名通道评测回放（票 #23）：录音 decisive 棘轮 + 非法提名冻结。

    门禁语义：nominations_recording.json 是 11 批宿主 agent 盲提的冻结录音
    （生产同形态材料，无答案访问）；回放经与生产同一实现的校验合并后，
    decisive 率（触发 ∧ 缺失 ∧ 答案可解析的字段里，答案进合并候选单的
    比例）不得低于基线，非法提名数不得偏离基线。录音重录或检索改进后
    重跑 eval_retrieval.py --nominations 更新基线（棘轮只升不降）。
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.baseline = _load_baseline()
        cls.annotations = er.load_annotations(ANNOTATIONS_PATH)
        cls.catalog = standard_catalog.load_catalog()
        cls.nominations = er.load_nominations(NOMINATIONS_PATH)
        cls.metrics = er.nomination_metrics(
            cls.annotations, cls.catalog, top_k=cls.baseline["top_k"],
            nominations=cls.nominations,
        )

    def test_recording_covers_triggered_population(self) -> None:
        # 录音身份：1,315 触发字段全覆盖（2026-12-10 录制，其中 69 个
        # 提名为空＝子 agent 判定目录无合理对应）
        self.assertEqual(self.metrics["recorded_fields"], 1315)
        self.assertGreater(self.metrics["nominated_fields"], 1200)

    def test_nomination_metrics_shape(self) -> None:
        for section in ("unambiguous", "ambiguous"):
            block = self.metrics["decisive"][section]
            self.assertGreater(block["miss_fields"], 0)
            self.assertGreater(block["rescued_fields"], 0)
            self.assertGreaterEqual(block["decisive_rate"], 0.0)
            self.assertLessEqual(block["decisive_rate"], 1.0)
        self.assertGreaterEqual(
            self.metrics["merged_recall"]["unambiguous"],
            self.metrics["decisive"]["unambiguous"]["decisive_rate"],
        )

    def test_decisive_no_regression(self) -> None:
        baseline_nom = self.baseline["nomination"]["decisive"]
        for section in ("unambiguous", "ambiguous"):
            self.assertGreaterEqual(
                self.metrics["decisive"][section]["decisive_rate"],
                baseline_nom[section]["decisive_rate"],
                msg=(
                    f"{section} decisive 率回退："
                    f"{self.metrics['decisive'][section]['decisive_rate']}"
                    f" < 基线 {baseline_nom[section]['decisive_rate']}"
                ),
            )

    def test_invalid_nominations_frozen(self) -> None:
        # 验收「提名 100% 过目录校验」：录音回放不产生新的非法提名
        self.assertEqual(
            self.metrics["invalid_nominations"],
            self.baseline["nomination"]["invalid_nominations"],
        )

    def test_merged_does_not_displace_lexical(self) -> None:
        # 只补空不夺位：抽 3 个有提名的字段，合并列表的词法前缀逐位不变
        retriever = er.CandidateRetriever(self.catalog)
        priors = er.build_value_priors(self.annotations)
        sampled = [
            name for name in ("evtcount", "payload", "login_ip")
            if name in self.nominations
        ][:3]
        self.assertTrue(sampled, msg="抽样字段都不在录音里")
        for name in sampled:
            lexical = retriever.retrieve(name, 10, priors.get(name) or None)
            merged, _ = er.merge_agent_candidates(
                lexical, self.nominations.get(name, []), self.catalog
            )
            self.assertEqual(
                [c.name for c in merged[: len(lexical)]],
                [c.name for c in lexical],
                msg=f"{name} 的词法候选被夺位",
            )


if __name__ == "__main__":
    unittest.main()
