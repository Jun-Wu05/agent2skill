"""缺省产物命名与 --output 缺省选择帮手（report.py 收口 #18/#19）。

单一事实源：DEFAULT_OUTPUT_SUFFIXES 总表 + default_output_path 拼装 +
resolve_output 显式值优先选择。既有产物名一字不变；未知语义键拒绝。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills" / "parser-skills"
for path in (str(ROOT), str(SKILLS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import pytest  # noqa: E402

from _shared.report import (  # noqa: E402
    DEFAULT_OUTPUT_SUFFIXES,
    default_output_path,
    resolve_output,
)


class TestDefaultOutputPath:
    def test_normal_stem(self):
        path = default_output_path(Path("testdata/天擎.json"), "classified")
        assert path == Path("testdata/天擎_classified.json")

    def test_stem_keeps_inner_dots(self):
        # stem 含点号原样保留：sample_config.base64 → sample_config.base64_modified
        path = default_output_path(Path("in/sample_config.base64.json"), "modified")
        assert path == Path("in/sample_config.base64_modified.json")

    def test_base_override(self):
        # mapping_finalize 白板路径：基名由脚本算好传入（剥 _subrules）
        path = default_output_path(
            Path("out/天擎_subrules.json"), "mapped_subrules", base="天擎"
        )
        assert path == Path("out/天擎_mapped_subrules.json")

    def test_unknown_kind_rejected(self):
        with pytest.raises(ValueError):
            default_output_path(Path("x.json"), "no_such_kind")

    def test_catalog_covers_all_call_sites(self):
        expected = {
            "modified", "adjusted", "candidates", "mapped_subrules",
            "entry_rules", "mapped_config", "classified", "subrules",
            "stats", "enum_values", "enumfilled", "enumunmapped",
            "threat_worklist", "threatfilled",
        }
        assert expected == set(DEFAULT_OUTPUT_SUFFIXES)


class TestResolveOutput:
    def test_explicit_wins(self):
        # 用户传了 --output → 原样用之，不查总表
        path = resolve_output("out/自定义.json", Path("in/a.json"), "modified")
        assert path == Path("out/自定义.json")

    def test_none_falls_back_to_catalog(self):
        path = resolve_output(None, Path("in/天擎.json"), "classified")
        assert path == Path("in/天擎_classified.json")

    def test_empty_string_falls_back(self):
        # 判断口径与既有三元一致：空串不算显式（if args.output 的 truthy 语义）
        path = resolve_output("", Path("in/a.json"), "stats")
        assert path == Path("in/a_stats.json")

    def test_base_passthrough(self):
        # mapping_finalize 白板路径：基名由脚本算好传入（剥 _subrules）
        path = resolve_output(
            None, Path("out/天擎_subrules.json"), "mapped_subrules", base="天擎"
        )
        assert path == Path("out/天擎_mapped_subrules.json")

    def test_unknown_kind_rejected_on_fallback(self):
        with pytest.raises(ValueError):
            resolve_output(None, Path("x.json"), "no_such_kind")

    def test_explicit_short_circuits_kind(self):
        # 显式值优先：kind 不参与求值（与既有三元短路语义一致）
        path = resolve_output("out/自定义.json", Path("x.json"), "no_such_kind")
        assert path == Path("out/自定义.json")


class TestHelpTextFromCatalog:
    def test_mapping_adjust_help_uses_catalog(self):
        """help 文本与总表同源：--help 里的缺省名由总表拼接而来。"""
        import contextlib
        import io

        SCRIPTS = SKILLS / "field-mapping" / "scripts"
        if str(SCRIPTS) not in sys.path:
            sys.path.insert(0, str(SCRIPTS))
        import mapping_adjust

        buffer = io.StringIO()
        with pytest.raises(SystemExit) as excinfo, \
                contextlib.redirect_stdout(buffer):
            mapping_adjust.main(["--help"])
        assert excinfo.value.code == 0
        assert (
            f"缺省 <输入名>{DEFAULT_OUTPUT_SUFFIXES['adjusted']}" in buffer.getvalue()
        )
