"""统一结果输出：结果 JSON + 平台可导入的 Base64 导出文件 + 字段映射对应表。

产物分级（用户裁决 2026-12-07）：
- **最终产物**（缺省落盘输入同目录）：平台可导入的 Base64 导出、日志类型
  分类 JSON、字段映射对应表 xlsx。映射链路最终产物带「厂商+产品」前缀
  （如 ``360epp_入口规则_20261207_1657.txt``，前缀由收口脚本传入）。
- **中间产物**（``INTERMEDIATE_KINDS``：特征统计/映射候选/白板子规则/
  映射后子规则/入口规则 JSON）缺省写系统临时目录，stdout 摘要照报完整
  路径，链路衔接不受影响；工作目录只留最终产物。跨会话续跑经最终产物
  重新进入（Base64 txt 属配置族输入）。

导出文件名时间戳格式（%Y%m%d_%H%M）为跨入口兼容接口，不得漂移。
"""

from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path

from _shared.config_io import encode_config_b64, save_entities

DOWNLOAD_NAME_TEMPLATES: dict[str, str] = {
    # 产物类型 → 文件名模板（{timestamp} 占位），随增量扩充
    "current_config": "现有配置_{timestamp}.txt",
    "field_adjusted_config": "字段调整配置_{timestamp}.txt",
    "unmappedconfig_subrules": "白板子规则_{timestamp}.txt",
    "mappedconfig_subrules": "汇总子规则_{timestamp}.txt",
    "mappedconfig_mainrules": "入口规则_{timestamp}.txt",
    "fieldmapped_config": "映射后配置_{timestamp}.txt",
    "enummapping_config": "枚举映射配置_{timestamp}.txt",
    "enumvalues_table": "枚举值表_{timestamp}.xlsx",
    "threatmapping_config": "威胁映射配置_{timestamp}.txt",
    "mappingadjusted_config": "归属调整配置_{timestamp}.txt",
    "mapping_table": "字段映射对应表_{timestamp}.xlsx",
}

_TIMESTAMP_FORMAT = "%Y%m%d_%H%M"

# 中间产物语义键：缺省写系统临时目录（不落输入同目录）。
# 显式 --output / --*-output 指定路径时仍按指定值落盘。
INTERMEDIATE_KINDS: frozenset[str] = frozenset(
    {"stats", "candidates", "subrules", "mapped_subrules", "entry_rules"}
)

# 固定语义名产物：缺省名与输入文件名解耦 = 语义名 + 时间戳（最终产物，
# 落输入同目录）。classified 纯分类场景不采集厂商/产品（用户裁决
# 2026-12-07），故无前缀、不再携带源文件名。
FIXED_OUTPUT_NAMES: dict[str, str] = {
    "classified": "日志类型分类_{timestamp}.json",
}

# 缺省产物后缀总表：语义键 → 文件名后缀（含 .json）。
# 各脚本缺省产物路径与 argparse help 文本一律从这张表取值，
# 改名只改此处一行（对齐 DOWNLOAD_NAME_TEMPLATES 的收口先例）。
DEFAULT_OUTPUT_SUFFIXES: dict[str, str] = {
    "modified": "_修改后.json",               # field-adjust 五子命令（cli.py）
    "adjusted": "_归属调整.json",             # field-mapping 手动调整
    "candidates": "_映射候选.json",           # field-mapping 候选开单（中间产物）
    "mapped_subrules": "_子规则_映射后.json", # field-mapping 收口（白板路径，中间产物）
    "entry_rules": "_入口规则.json",          # field-mapping 收口（入口规则，中间产物）
    "mapped_config": "_映射后配置.json",      # field-mapping 收口（配置路径）
    "subrules": "_白板子规则.json",           # log-classification 收口（白板子规则，中间产物）
    "stats": "_特征统计.json",                # log-classification 统计（中间产物）
    "enum_values": "_枚举值.json",            # enum-mapping 提取
    "enumfilled": "_枚举填充后.json",         # enum-mapping 填充
    "enumunmapped": "_枚举取消后.json",       # enum-mapping 取消映射
    "threat_worklist": "_威胁工作单.json",    # threat-type 工作单
    "threatfilled": "_威胁填充后.json",       # threat-type 收口
}


def default_output_path(
    input_path: str | Path, kind: str, *, base: str | None = None
) -> Path:
    """按语义键拼装缺省产物路径。

    固定语义名产物（``FIXED_OUTPUT_NAMES``）：``<输入同目录>/<语义名>_<时间戳>``；
    其余最终产物：``<输入同目录>/<基名><后缀>``；中间产物
    （``INTERMEDIATE_KINDS``）：``<系统临时目录>/<基名><后缀>``。
    kind 未知时抛 ValueError；base 缺省取输入文件 stem（含内部点号），
    脚本可传自己算好的基名（如 mapping_finalize 白板路径剥掉
    _白板子规则 后的基名）。
    """
    fixed = FIXED_OUTPUT_NAMES.get(kind)
    if fixed is not None:
        timestamp = datetime.now().strftime(_TIMESTAMP_FORMAT)
        return Path(input_path).parent / fixed.format(timestamp=timestamp)
    suffix = DEFAULT_OUTPUT_SUFFIXES.get(kind)
    if suffix is None:
        raise ValueError(f"不支持的缺省产物类型: {kind}")
    base_stem = input_path.stem if base is None else base
    if kind in INTERMEDIATE_KINDS:
        return Path(tempfile.gettempdir()) / (base_stem + suffix)
    return Path(input_path).with_name(base_stem + suffix)


def resolve_output(
    explicit: str | Path | None,
    input_path: str | Path,
    kind: str,
    *,
    base: str | None = None,
) -> Path:
    """--output 显式值优先，否则按总表拼缺省产物路径。

    explicit 非空（用户传了 --output / --subrules-output / --entry-output
    等显式产物参数）→ 原样用之，kind 不参与求值；否则等价
    default_output_path(input_path, kind, base=base)。判断口径为 truthy
    （空串不算显式），与收口前的三元形状逐点一致。
    """
    if explicit:
        return Path(explicit)
    return default_output_path(input_path, kind, base=base)


def print_error(code: str, message: str) -> int:
    """打印稳定错误码 JSON 到 stdout，返回失败退出码 1。"""
    print(
        json.dumps(
            {"status": "error", "code": code, "message": message},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 1


def download_filename(
    kind: str, timestamp: str | None = None, *, prefix: str | None = None
) -> str:
    """按产物语义生成导出文件名；未知类型抛 ValueError。

    prefix 非空时作为文件名前缀（``<prefix>_<模板名>``），映射链路
    最终产物用它携带「厂商+产品」（如 ``360epp_入口规则_20261207_1657.txt``）。
    """
    template = DOWNLOAD_NAME_TEMPLATES.get(kind)
    if template is None:
        raise ValueError(f"不支持的下载产物类型: {kind}")
    if timestamp is None:
        timestamp = datetime.now().strftime(_TIMESTAMP_FORMAT)
    name = template.format(timestamp=timestamp)
    if prefix:
        name = f"{prefix}_{name}"
    return name


def write_result(
    entities: list,
    output: str | Path,
    export_path: str | Path | None = None,
    kind: str = "field_adjusted_config",
    make_export: bool = True,
    export_prefix: str | None = None,
) -> dict:
    """写出结果 JSON 与 Base64 导出文件，返回两个落盘路径。

    output        : 结果 JSON（技能间文件衔接的产物形态）。
    export_path   : 平台可导入的 Base64 文件；缺省写到 output 同目录，文件名
                    按导出命名（如 ``字段调整配置_20261117_0830.txt``）。
    export_prefix : 导出文件名前缀（厂商+产品），与 export_path 互斥使用——
                    显式给了 export_path 时前缀不再参与。
    """
    json_path = save_entities(entities, output)
    export_written: Path | None = None
    if make_export:
        export_target = (
            Path(export_path)
            if export_path is not None
            else json_path.parent
            / download_filename(kind, prefix=export_prefix)
        )
        export_target.parent.mkdir(parents=True, exist_ok=True)
        export_target.write_text(encode_config_b64(entities) + "\n", encoding="utf-8")
        export_written = export_target
    return {"json_path": json_path, "export_path": export_written}


def write_mapping_table(path: str | Path, sheets: list[dict]) -> Path:
    """写字段映射对应表 xlsx（用户裁决 2026-12-07）。

    sheets: [{"name": <sheet 名，一般用日志类型>, "grid": [[单元格, ...], ...]}]。
    每张 sheet 的 grid 前几行为表头标注（日志类型/事件名称/事件级别/威胁类型/
    操作类型），随后为「原始字段 | 标准字段 | 状态」映射明细。快照定位：
    只读存档，修改走 field-mapping 手动调整。
    """
    from openpyxl import Workbook  # 唯一第三方依赖，延迟导入保持模块轻量

    workbook = Workbook()
    workbook.remove(workbook.active)
    for sheet in sheets:
        worksheet = workbook.create_sheet(title=str(sheet["name"])[:31])
        for row in sheet["grid"]:
            worksheet.append(["" if cell is None else cell for cell in row])
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(target)
    return target
