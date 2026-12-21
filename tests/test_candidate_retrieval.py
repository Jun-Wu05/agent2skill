"""candidate_retrieval 单元测试：词法打分候选检索（Top-K 附元数据）。

接缝：_shared.candidate_retrieval 的公开 API——Candidate /
CandidateRetriever（retrieve）/ retrieve_candidates。召回断言用技能 assets/
真实资产（625 条目录），边界断言用合成目录（StandardFieldCatalog
公开构造）。
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT), str(ROOT / "skills" / "parser-skills")):
    if path not in sys.path:
        sys.path.insert(0, path)

from _shared import standard_catalog  # noqa: E402
from _shared.candidate_retrieval import (  # noqa: E402
    Candidate,
    CandidateRetriever,
    detect_value_prior,
    retrieve_candidates,
)


def _field(name, field_name, data_type="字符", description="", enum_values="", objects=""):
    return standard_catalog.StandardField(
        system_property_name=name,
        category="基础属性",
        field_name=field_name,
        data_type=data_type,
        description=description,
        enum_values=enum_values,
        objects=objects,
    )


def _catalog(fields, synonyms=None, tag_rules=None):
    return standard_catalog.StandardFieldCatalog(
        fields, synonyms or {}, tag_rules or {}
    )


class ExactLayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = standard_catalog.load_catalog()

    def _names(self, field_name, top_k=10):
        return [c.name for c in retrieve_candidates(field_name, self.catalog, top_k)]

    def test_exact_hit_by_normalized_name(self):
        names = self._names("src_address")
        self.assertEqual(names[0], "源地址")
        first = retrieve_candidates("src_address", self.catalog)[0]
        self.assertEqual(first.score, 1.0)
        self.assertEqual(first.field_name, "src_address")
        self.assertEqual(first.by_stripped, "")

    def test_exact_hit_by_compact_name(self):
        self.assertEqual(self._names("srcaddress")[0], "源地址")

    def test_exact_hit_by_system_name(self):
        self.assertEqual(self._names("源地址")[0], "源地址")

    def test_exact_hit_by_zh_alias(self):
        # 「结果」是 synonyms 键 result 的 zh 别名，注册指向「事件结果」行
        self.assertEqual(self._names("结果")[0], "事件结果")

    def test_blacklist_never_in_candidates(self):
        for query in ("事件名称", "event_name", "event_level", "log_type", "threat_type"):
            with self.subTest(query=query):
                names = self._names(query)
                self.assertNotIn("事件名称", names)
                self.assertNotIn("事件级别", names)
                self.assertNotIn("日志类型", names)
                self.assertNotIn("威胁类型", names)


class LexicalLayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = standard_catalog.load_catalog()

    def test_english_query_recalls_by_synonym_bridge(self):
        # 方案 A 核心命题：src_ip 经同义词表（src→source + zh 源/源地址）召回「源地址」
        names = [c.name for c in retrieve_candidates("src_ip", self.catalog)]
        self.assertIn("源地址", names)

    def test_english_query_recalls_destination(self):
        names = [c.name for c in retrieve_candidates("dst_ip", self.catalog)]
        self.assertIn("目的地址", names)

    def test_zh_query_recalls_by_char_similarity(self):
        names = [c.name for c in retrieve_candidates("源IP", self.catalog)]
        self.assertIn("源地址", names)

    def test_top_k_truncation(self):
        self.assertLessEqual(len(retrieve_candidates("user", self.catalog)), 10)
        self.assertLessEqual(len(retrieve_candidates("user", self.catalog, top_k=3)), 3)

    def test_candidate_metadata_enriched(self):
        candidates = retrieve_candidates("http_method", self.catalog)
        first = candidates[0]
        self.assertEqual(first.name, "HTTP请求方法")
        self.assertEqual(first.data_type, "枚举")
        self.assertEqual(first.object, "http协议")
        self.assertIn("GET", first.enum_whitelist)

    def test_gibberish_query_never_exact_hits(self):
        # 阈值下丢弃的行为由合成目录测试钉死；真实目录只保证乱串永不精确命中
        for candidate in retrieve_candidates("zzzqqq123xyz", self.catalog):
            self.assertLess(candidate.score, 1.0)


class SyntheticCatalogTest(unittest.TestCase):
    def test_stripped_prefix_exact_hit(self):
        catalog = _catalog([_field("严重级别", "severity")])
        candidates = retrieve_candidates("data.severity", catalog)
        self.assertEqual(candidates[0].name, "严重级别")
        self.assertEqual(candidates[0].score, 1.0)
        self.assertEqual(candidates[0].by_stripped, "severity")

    def test_exact_tier_beats_equal_score_lexical(self):
        # src_ip 精确命中 A（tier 0）；ip_src 词法 jaccard 满分（tier 1）→ A 置顶
        catalog = _catalog(
            [_field("源地址", "src_ip"), _field("对端地址", "ip_src")]
        )
        candidates = retrieve_candidates("src_ip", catalog)
        self.assertEqual(candidates[0].name, "源地址")
        self.assertEqual(candidates[0].score, 1.0)
        self.assertEqual(candidates[1].name, "对端地址")

    def test_two_level_stripped_prefix(self):
        catalog = _catalog([_field("源地址", "sip")])
        candidates = retrieve_candidates("original_log_1.origin.sip", catalog)
        self.assertEqual(candidates[0].name, "源地址")
        self.assertEqual(candidates[0].by_stripped, "sip")

    def test_dedupe_exact_overrides_lexical(self):
        # 同一记录既被精确层命中又有词法分：只出现一次且取 1.0
        catalog = _catalog(
            [_field("源地址", "src_ip"), _field("干扰项", "src_ip_backup")]
        )
        candidates = retrieve_candidates("src_ip", catalog)
        names = [c.name for c in candidates]
        self.assertEqual(names.count("源地址"), 1)
        self.assertEqual(candidates[0].score, 1.0)

    def test_below_threshold_dropped(self):
        catalog = _catalog([_field("无关字段", "unrelated_thing")])
        self.assertEqual(retrieve_candidates("zzz", catalog), [])

    def test_char_layer_recalls_typo(self):
        # 字符层兜底：拼写差一个字母的查询仍须召回（2-gram Dice 下近满分）
        catalog = _catalog([_field("源地址", "src_address")])
        candidates = retrieve_candidates("src_adress", catalog)
        self.assertEqual([c.name for c in candidates], ["源地址"])
        self.assertFalse(candidates[0].exact)

    def test_empty_query_returns_empty(self):
        catalog = _catalog([_field("源地址", "src_ip")])
        self.assertEqual(retrieve_candidates("", catalog), [])

    def test_no_blacklist_hit_even_in_synthetic(self):
        catalog = _catalog(
            [_field("事件名称", "event_name"), _field("源地址", "src_ip")]
        )
        names = [c.name for c in retrieve_candidates("event_name", catalog)]
        self.assertNotIn("事件名称", names)

    def test_description_keywords_are_only_signal(self):
        # lessee 只出现在描述里；字段名与查询零字符重叠，无描述则该查询零命中
        catalog = _catalog(
            [_field("租户名称", "org_unit", description="lessee identifier 租户标识")]
        )
        candidates = retrieve_candidates("lessee_id", catalog)
        self.assertEqual([c.name for c in candidates], ["租户名称"])
        without_desc = _catalog([_field("租户名称", "org_unit")])
        self.assertEqual(retrieve_candidates("lessee_id", without_desc), [])


class RetrieverBatchTest(unittest.TestCase):
    def test_retriever_reuses_catalog_and_matches_convenience(self):
        catalog = standard_catalog.load_catalog()
        retriever = CandidateRetriever(catalog)
        via_retriever = retriever.retrieve("dst_ip")
        via_function = retrieve_candidates("dst_ip", catalog)
        self.assertEqual(
            [c.name for c in via_retriever], [c.name for c in via_function]
        )

    def test_candidate_as_dict_shape(self):
        catalog = standard_catalog.load_catalog()
        first = retrieve_candidates("http_method", catalog)[0]
        payload = first.as_dict()
        self.assertEqual(
            sorted(payload),
            sorted(
                [
                    "name",
                    "score",
                    "field_name",
                    "by_stripped",
                    "object",
                    "type",
                    "description",
                    "enum_whitelist",
                    "source",
                ]
            ),
        )
        self.assertEqual(payload["name"], "HTTP请求方法")
        self.assertEqual(payload["source"], "lexical")
        self.assertIsInstance(payload["enum_whitelist"], list)


class ValuePriorTest(unittest.TestCase):
    """WS2 值先验：detect_value_prior 探测 + retrieve 先验重排（缺省关闭）。"""

    def test_detect_ip_majority(self):
        # 过半去重值匹配 IPv4 → IP 先验（混入少数主机名不改变判定）
        self.assertEqual(
            detect_value_prior(["10.0.0.1", "10.0.0.2", "hostname"]),
            frozenset({"IP"}),
        )

    def test_detect_int_all(self):
        self.assertEqual(
            detect_value_prior(["80", "443", "-1"]),
            frozenset({"整型", "长整型", "浮点数"}),
        )

    def test_detect_no_signal(self):
        # 空样本 / 混合样本 / 纯文本 → 无先验（枚举探测已被标定否定，不设分支）
        self.assertEqual(detect_value_prior([]), frozenset())
        self.assertEqual(detect_value_prior([""]), frozenset())
        self.assertEqual(detect_value_prior(["admin", "root"]), frozenset())
        self.assertEqual(
            detect_value_prior(["10.0.0.1", "admin", "root", "x", "y"]),
            frozenset(),
        )

    def test_prior_default_off_keeps_name_only_order(self):
        # 缺省 None 时排序与无先验完全一致（票 #24 验收：缺省关闭行为不变）
        catalog = standard_catalog.load_catalog()
        for query in ("client_port", "src", "dst_ip", "user"):
            with self.subTest(query=query):
                baseline = CandidateRetriever(catalog).retrieve(query, 10)
                self.assertEqual(
                    [c.name for c in retrieve_candidates(query, catalog)],
                    [c.name for c in baseline],
                )

    def test_numeric_prior_pulls_integer_answer_into_topk(self):
        # 标定存档案例（票 #24）：client_port 无先验时「源端口」被字符型候选
        # 压出 Top-10；数值先验把整型候选组提前，正解回榜
        catalog = standard_catalog.load_catalog()
        without = retrieve_candidates("client_port", catalog)
        self.assertNotIn("源端口", [c.name for c in without])
        with_prior = retrieve_candidates(
            "client_port", catalog,
            value_prior=frozenset({"整型", "长整型", "浮点数"}),
        )
        self.assertIn("源端口", [c.name for c in with_prior])

    def test_ip_prior_promotes_typed_answer(self):
        # 标定存档案例：src 的「源地址」rank3 → IP 先验下 rank1
        catalog = standard_catalog.load_catalog()
        without = retrieve_candidates("src", catalog)
        with_prior = retrieve_candidates("src", catalog, value_prior=frozenset({"IP"}))
        rank_before = [c.name for c in without].index("源地址") + 1
        rank_after = [c.name for c in with_prior].index("源地址") + 1
        self.assertEqual(rank_before, 3)
        self.assertEqual(rank_after, 1)

    def test_prior_never_affects_exact_tier(self):
        # 精确层命中不受先验影响（tier 0 恒在先验位之前）
        catalog = _catalog(
            [_field("源地址", "src_ip"), _field("对端地址", "ip_dst")]
        )
        candidates = retrieve_candidates(
            "src_ip", catalog, value_prior=frozenset({"IP"})
        )
        self.assertEqual(candidates[0].name, "源地址")
        self.assertEqual(candidates[0].score, 1.0)

    def test_prior_does_not_change_candidate_set(self):
        # 先验只重排：候选集合与阈值过滤不变（只加分不扣分的排序语义）。
        # top_k 取超大值拿全量候选集，避免截断掩盖差异。
        catalog = standard_catalog.load_catalog()
        for query in ("client_port", "src", "behavior_dstip"):
            with self.subTest(query=query):
                without = retrieve_candidates(query, catalog, top_k=100_000)
                with_prior = retrieve_candidates(
                    query, catalog, top_k=100_000,
                    value_prior=frozenset({"IP", "整型"}),
                )
                self.assertEqual(
                    sorted(c.name for c in without),
                    sorted(c.name for c in with_prior),
                )


if __name__ == "__main__":
    unittest.main()
