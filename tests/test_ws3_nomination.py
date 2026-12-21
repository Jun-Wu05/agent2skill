"""WS3 agent 提名通道单元测试：resolve_standard_field / merge_agent_candidates。

接缝：_shared.candidate_retrieval 的提名公开 API——resolve_standard_field
（确定性校验：目录外自造名/映射目标黑名单即拒）与 merge_agent_candidates
（只补空不夺位：合法提名以 source=agent 追加在词法候选之后）。边界断言用
合成目录，行为断言用技能 assets/ 真实资产。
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
    merge_agent_candidates,
    resolve_standard_field,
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


class ResolveStandardFieldTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = standard_catalog.load_catalog()

    def test_valid_name_resolves(self):
        record = resolve_standard_field("源地址", self.catalog)
        self.assertIsNotNone(record)
        self.assertEqual(record.system_property_name, "源地址")

    def test_blacklisted_name_rejected(self):
        # 黑名单成员在目录内合法，但映射目标禁止（专属链路持有）
        self.assertIsNone(resolve_standard_field("事件名称", self.catalog))
        self.assertIsNone(resolve_standard_field("日志类型", self.catalog))

    def test_made_up_name_rejected(self):
        self.assertIsNone(resolve_standard_field("自造的标准字段", self.catalog))


class MergeAgentCandidatesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = standard_catalog.load_catalog()

    def _lexical(self, field_name="evtcount", top_k=10):
        return retrieve_candidates(field_name, self.catalog, top_k)

    def test_append_after_lexical_without_displacing(self):
        lexical = self._lexical()
        # 前置：提名目标确实不在词法候选里（evtcount 无先验 Top-10 全是
        # 数值类字段，文件大小为字符型必然不在场）
        self.assertNotIn("文件大小", [c.name for c in lexical])
        merged, report = merge_agent_candidates(
            lexical, ["文件大小"], self.catalog
        )
        self.assertEqual([c.name for c in merged[: len(lexical)]],
                         [c.name for c in lexical])
        self.assertEqual(len(merged), len(lexical) + 1)
        self.assertEqual(merged[-1].name, "文件大小")
        self.assertEqual(merged[-1].source, "agent")
        self.assertFalse(merged[-1].exact)
        self.assertEqual(report["accepted"], ["文件大小"])
        self.assertEqual(report["rejected"], [])
        self.assertEqual(report["deduped"], [])

    def test_lexical_candidates_keep_source_lexical(self):
        merged, _ = merge_agent_candidates(self._lexical(), ["文件大小"], self.catalog)
        self.assertTrue(all(c.source == "lexical" for c in merged[:-1]))

    def test_duplicate_of_lexical_is_deduped(self):
        lexical = self._lexical()
        first_name = lexical[0].name
        merged, report = merge_agent_candidates(
            lexical, [first_name], self.catalog
        )
        self.assertEqual(len(merged), len(lexical))
        self.assertEqual(report["deduped"], [first_name])
        self.assertEqual(report["accepted"], [])

    def test_english_alias_of_lexical_is_deduped(self):
        # 评审修复（票 #23 双轴评审 c1）：去重按解析后的 system_property_name
        # 比对——agent 抄英文名（目录 lookup 接受）时与词法中文候选同指一个
        # 标准字段，不得以 source=agent 重复追加
        lexical = retrieve_candidates("src_address", self.catalog)
        self.assertEqual(lexical[0].name, "源地址")
        merged, report = merge_agent_candidates(
            lexical, ["src_address"], self.catalog
        )
        self.assertEqual(len(merged), len(lexical))
        self.assertEqual(report["deduped"], ["src_address"])
        self.assertEqual(report["accepted"], [])
        self.assertEqual(report["over_cap"], [])

    def test_invalid_nomination_rejected_and_reported(self):
        lexical = self._lexical()
        merged, report = merge_agent_candidates(
            lexical, ["自造的标准字段", "事件名称", "文件大小"], self.catalog
        )
        self.assertEqual(report["rejected"],
                         ["自造的标准字段", "事件名称"])
        self.assertEqual(report["accepted"], ["文件大小"])
        self.assertEqual([c.name for c in merged[-1:]], ["文件大小"])

    def test_cap_three_accepted(self):
        lexical = self._lexical()
        merged, report = merge_agent_candidates(
            lexical,
            ["源地址", "目的地址", "邮件主题", "威胁名称", "文件大小"],
            self.catalog,
        )
        self.assertEqual(report["accepted"], ["源地址", "目的地址", "邮件主题"])
        self.assertEqual(len(merged), len(lexical) + 3)
        # 评审修复（c3）：达 cap 后不中断遍历——超限的合法提名记 over_cap
        self.assertEqual(report["over_cap"], ["威胁名称", "文件大小"])

    def test_beyond_cap_does_not_mask_later_reports(self):
        # 达 cap 后的第 4+ 个提名：合法新名进 over_cap，后续的拒绝/去重照常报告
        lexical = self._lexical()
        first_name = lexical[0].name
        merged, report = merge_agent_candidates(
            lexical,
            ["文件大小", "威胁名称", "邮件主题", "自造的标准字段", first_name],
            self.catalog,
        )
        self.assertEqual(report["accepted"], ["文件大小", "威胁名称", "邮件主题"])
        self.assertEqual(report["over_cap"], [])
        self.assertEqual(report["rejected"], ["自造的标准字段"])
        self.assertEqual(report["deduped"], [first_name])
        self.assertEqual(len(merged), len(lexical) + 3)

    def test_empty_nominations_unchanged(self):
        lexical = self._lexical()
        merged, report = merge_agent_candidates(lexical, [], self.catalog)
        self.assertEqual(merged, lexical)
        self.assertEqual(
            report,
            {"accepted": [], "rejected": [], "deduped": [], "over_cap": []},
        )

    def test_agent_candidate_carries_catalog_metadata(self):
        merged, _ = merge_agent_candidates(
            self._lexical(), ["源地址"], self.catalog
        )
        agent = merged[-1]
        record = self.catalog.lookup("源地址")
        self.assertEqual(agent.field_name, record.field_name)
        self.assertEqual(agent.object, record.objects.split(",")[0].strip())
        self.assertEqual(agent.data_type, record.data_type)
        self.assertEqual(agent.description, record.description)


if __name__ == "__main__":
    unittest.main()
