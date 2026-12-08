"""缺省产物命名与 --output 缺省选择帮手（report.py 收口 #18/#19 + v0.15.0 分级）。

单一事实源：DEFAULT_OUTPUT_SUFFIXES 总表 + FIXED_OUTPUT_NAMES 固定语义名 +
default_output_path 拼装 + resolve_output 显式值优先选择。最终产物落输入
同目录、中文名；中间产物（INTERMEDIATE_KINDS）缺省写系统临时目录；
classified 与源文件名解耦（语义名+时间戳）。导出名支持厂商+产品前缀。
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills" / "parser-skills"
for path in (str(ROOT), str(SKILLS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import pytest  # noqa: E402

from _shared.report import (  # noqa: E402
    DEFAULT_OUTPUT_SUFFIXES,
    FIXED_OUTPUT_NAMES,
    INTERMEDIATE_KINDS,
    default_output_path,
    download_filename,
    resolve_output,
    write_mapping_table,
)


class TestDefaultOutputPath:
    def test_classified_fixed_semantic_name(self):
        # classified：固定语义名 + 时间戳，与源文件名解耦，落输入同目录
        path = default_output_path(Path("testdata/天擎.json"), "classified")
        assert path.parent == Path("testdata")
        assert re.fullmatch(r"日志类型分类_\d{8}_\d{4}\.json", path.name)

    def test_stem_keeps_inner_dots(self):
        # stem 含点号原样保留：sample_config.base64 → sample_config.base64_修改后
        path = default_output_path(Path("in/sample_config.base64.json"), "modified")
        assert path == Path("in/sample_config.base64_修改后.json")

    def test_intermediate_kind_goes_to_tempdir(self):
        # 中间产物：系统临时目录 + 中文名，与输入位置无关
        path = default_output_path(
            Path("out/天擎_subrules.json"), "mapped_subrules", base="天擎"
        )
        assert path == Path(tempfile.gettempdir()) / "天擎_子规则_映射后.json"

    def test_intermediate_kinds_membership(self):
        assert INTERMEDIATE_KINDS == frozenset(
            {"stats", "candidates", "subrules", "mapped_subrules", "entry_rules"}
        )
        for kind in INTERMEDIATE_KINDS:
            path = default_output_path(Path("in/a.json"), kind, base="a")
            assert path.parent == Path(tempfile.gettempdir())

    def test_final_kinds_stay_in_input_dir(self):
        for kind in ("modified", "adjusted", "mapped_config"):
            path = default_output_path(Path("in/a.json"), kind, base="a")
            assert path.parent == Path("in")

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
        assert expected == set(DEFAULT_OUTPUT_SUFFIXES) | set(FIXED_OUTPUT_NAMES)


class TestResolveOutput:
    def test_explicit_wins(self):
        # 用户传了 --output → 原样用之，不查总表（中间产物也尊重显式值）
        path = resolve_output("out/自定义.json", Path("in/a.json"), "modified")
        assert path == Path("out/自定义.json")

    def test_explicit_wins_for_intermediate_kind(self):
        path = resolve_output(
            "out/自定义.json", Path("in/a.json"), "stats"
        )
        assert path == Path("out/自定义.json")

    def test_none_falls_back_to_catalog(self):
        path = resolve_output(None, Path("in/天擎.json"), "classified")
        assert path.parent == Path("in")
        assert re.fullmatch(r"日志类型分类_\d{8}_\d{4}\.json", path.name)

    def test_empty_string_falls_back(self):
        # 判断口径与既有三元一致：空串不算显式（if args.output 的 truthy 语义）
        path = resolve_output("", Path("in/a.json"), "stats")
        assert path == Path(tempfile.gettempdir()) / "a_特征统计.json"

    def test_base_passthrough(self):
        # mapping_finalize 白板路径：基名由脚本算好传入（剥 _白板子规则/_subrules）
        path = resolve_output(
            None, Path("out/天擎_subrules.json"), "mapped_subrules", base="天擎"
        )
        assert path == Path(tempfile.gettempdir()) / "天擎_子规则_映射后.json"

    def test_unknown_kind_rejected_on_fallback(self):
        with pytest.raises(ValueError):
            resolve_output(None, Path("x.json"), "no_such_kind")

    def test_explicit_short_circuits_kind(self):
        # 显式值优先：kind 不参与求值（与既有三元短路语义一致）
        path = resolve_output("out/自定义.json", Path("x.json"), "no_such_kind")
        assert path == Path("out/自定义.json")


class TestDownloadFilename:
    def test_chinese_names(self):
        assert download_filename("mappedconfig_mainrules", "20261207_1657") == (
            "入口规则_20261207_1657.txt"
        )
        assert download_filename("mappedconfig_subrules", "20261207_1657") == (
            "汇总子规则_20261207_1657.txt"
        )
        assert download_filename("unmappedconfig_subrules", "20261207_1657") == (
            "白板子规则_20261207_1657.txt"
        )

    def test_prefix_prepends(self):
        assert download_filename(
            "mappedconfig_mainrules", "20261207_1657", prefix="360epp"
        ) == "360epp_入口规则_20261207_1657.txt"

    def test_no_prefix_by_default(self):
        assert download_filename("field_adjusted_config", "20261207_1657") == (
            "字段调整配置_20261207_1657.txt"
        )

    def test_unknown_kind_rejected(self):
        with pytest.raises(ValueError):
            download_filename("no_such_kind", "20261207_1657")


class TestWriteMappingTable:
    def test_writes_one_sheet_per_subrule(self):
        import openpyxl

        target = Path(tempfile.mkdtemp()) / "360epp_字段映射对应表_20261207_1657.xlsx"
        sheets = [
            {
                "name": "xc_asset_acquire_run_info",
                "grid": [
                    ["日志类型", "xc_asset_acquire_run_info"],
                    ["事件名称", "资源监控"],
                    ["事件级别", "信息"],
                    [],
                    ["原始字段", "标准字段", "状态"],
                    ["cpu_rate", "CPU使用率", "已映射"],
                    ["menory_rate", "-", "未匹配"],
                ],
            },
            {
                "name": "360exthost_client_update_log",
                "grid": [
                    ["日志类型", "360exthost_client_update_log"],
                    ["事件名称", "其他日志"],
                    ["事件级别", "信息"],
                    [],
                    ["原始字段", "标准字段", "状态"],
                    ["version", "软件版本", "已映射"],
                ],
            },
        ]
        written = write_mapping_table(target, sheets)
        assert written == target
        workbook = openpyxl.load_workbook(target)
        assert workbook.sheetnames == [
            "xc_asset_acquire_run_info",
            "360exthost_client_update_log",
        ]
        rows = list(workbook["xc_asset_acquire_run_info"].iter_rows(values_only=True))
        assert list(rows[0][:2]) == ["日志类型", "xc_asset_acquire_run_info"]
        assert list(rows[4][:3]) == ["原始字段", "标准字段", "状态"]
        assert list(rows[5]) == ["cpu_rate", "CPU使用率", "已映射"]
        assert list(rows[6]) == ["menory_rate", "-", "未匹配"]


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
