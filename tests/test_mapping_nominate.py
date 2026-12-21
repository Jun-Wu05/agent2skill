"""mapping_nominate 单元测试：WS3 提名校验合并（阶段②前置）。

接缝：field-mapping/scripts/mapping_nominate.py 的 main（进程内调用，
文件契约）——读阶段①候选单与宿主 agent 提名表，确定性校验（目录外/
黑名单即拒、去重、≤3 截断、非触发字段跳过）后把合法提名以
source=agent 追加进候选单（只补空不夺位）。
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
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

import mapping_candidates as mc  # noqa: E402
import mapping_nominate as mn  # noqa: E402
from field_adjust_helpers import norm_entry  # noqa: E402
from _shared import standard_catalog  # noqa: E402


def _subrule(name, *, normalize=None, sample=""):
    return {
        "name": name,
        "parser": {"name": "json", "tab": "=", "delimit": " "},
        "normalize": normalize if normalize is not None else [],
        "sample": sample,
    }


class MappingNominateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = standard_catalog.load_catalog()

    def _write_candidates(self, tmp):
        """造一份 --nomination 开单产物（src_address 精确命中 + evtcount 触发）。"""
        entities = [
            _subrule(
                "a_子规则",
                normalize=[norm_entry("src_address"), norm_entry("evtcount")],
                sample='{"src_address": "1.1.1.1", "evtcount": 1}',
            )
        ]
        rules = mc.collect_subrule_rules(entities)
        document, _ = mc.build_candidates_document(
            rules, mc.build_sample_profiles(rules), self.catalog,
            nomination=True,
        )
        path = tmp / "candidates.json"
        path.write_text(
            json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return path, document

    def _run(self, argv):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = mn.main(argv)
        return code, stdout.getvalue()

    def test_merge_appends_agent_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            candidates, document = self._write_candidates(tmp_path)
            evtcount_before = next(
                f for f in document["fields"] if f["field"] == "evtcount"
            )
            before_names = [c["name"] for c in evtcount_before["candidates"]]
            self.assertNotIn("文件大小", before_names)

            nominations = tmp_path / "nominations.json"
            nominations.write_text(
                json.dumps(
                    {
                        "nominations": [
                            {
                                "field": "evtcount",
                                "nominated": [
                                    "文件大小", "自造的标准字段",
                                    "威胁名称", "邮件主题", "源地址",
                                ],
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            out = tmp_path / "candidates_v2.json"
            code, stdout = self._run(
                [
                    "--candidates", str(candidates),
                    "--nominations", str(nominations),
                    "--output", str(out),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], "success")
            # ≤3 截断（评审修复 c3：明细到名字——第 4/5 个合法新名记 over_cap）
            self.assertEqual(
                payload["over_cap"], [{"field": "evtcount", "name": "源地址"}]
            )
            merged_doc = json.loads(out.read_text(encoding="utf-8"))
            evtcount = next(
                f for f in merged_doc["fields"] if f["field"] == "evtcount"
            )
            names = [c["name"] for c in evtcount["candidates"]]
            # 只补空不夺位：词法候选原序保留为前缀，agent 候选追加尾部
            self.assertEqual(names[: len(before_names)], before_names)
            self.assertEqual(names[len(before_names):],
                             ["文件大小", "威胁名称", "邮件主题"])
            agent_entries = evtcount["candidates"][len(before_names):]
            self.assertTrue(all(c["source"] == "agent" for c in agent_entries))
            # 拒绝明细
            self.assertEqual(
                payload["rejected"],
                [{"field": "evtcount", "name": "自造的标准字段"}],
            )

    def test_non_triggered_field_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            candidates, _ = self._write_candidates(tmp_path)
            nominations = tmp_path / "nominations.json"
            nominations.write_text(
                json.dumps(
                    [{"field": "src_address", "nominated": ["源地址"]}],
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            out = tmp_path / "candidates_v2.json"
            code, stdout = self._run(
                [
                    "--candidates", str(candidates),
                    "--nominations", str(nominations),
                    "--output", str(out),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(stdout)
            self.assertEqual(payload["skipped_not_triggered"], ["src_address"])
            merged_doc = json.loads(out.read_text(encoding="utf-8"))
            src = next(
                f for f in merged_doc["fields"] if f["field"] == "src_address"
            )
            self.assertTrue(
                all(c["source"] == "lexical" for c in src["candidates"])
            )

    def test_unknown_field_trimmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            candidates, _ = self._write_candidates(tmp_path)
            nominations = tmp_path / "nominations.json"
            nominations.write_text(
                json.dumps(
                    [{"field": "不存在的字段", "nominated": ["源地址"]}],
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            out = tmp_path / "candidates_v2.json"
            code, stdout = self._run(
                [
                    "--candidates", str(candidates),
                    "--nominations", str(nominations),
                    "--output", str(out),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(stdout)
            self.assertEqual(payload["trimmed"], ["不存在的字段"])

    def test_duplicate_of_lexical_deduped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            candidates, document = self._write_candidates(tmp_path)
            evtcount = next(
                f for f in document["fields"] if f["field"] == "evtcount"
            )
            first_name = evtcount["candidates"][0]["name"]
            nominations = tmp_path / "nominations.json"
            nominations.write_text(
                json.dumps(
                    [{"field": "evtcount", "nominated": [first_name]}],
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            out = tmp_path / "candidates_v2.json"
            code, stdout = self._run(
                [
                    "--candidates", str(candidates),
                    "--nominations", str(nominations),
                    "--output", str(out),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(stdout)
            self.assertEqual(
                payload["deduped"], [{"field": "evtcount", "name": first_name}]
            )
            merged_doc = json.loads(out.read_text(encoding="utf-8"))
            evt = next(
                f for f in merged_doc["fields"] if f["field"] == "evtcount"
            )
            self.assertEqual(
                len(evt["candidates"]), len(evtcount["candidates"])
            )

    def test_missing_candidates_invalid_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nominations = tmp_path / "nominations.json"
            nominations.write_text("[]", encoding="utf-8")
            code, stdout = self._run(
                [
                    "--candidates", str(tmp_path / "nope.json"),
                    "--nominations", str(nominations),
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("input_required", stdout)


if __name__ == "__main__":
    unittest.main()
