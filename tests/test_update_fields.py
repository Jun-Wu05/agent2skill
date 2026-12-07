"""update_fields 日志类型改值通道单元与端到端测试（field-adjust 第六子命令，#17）。

单一事实源：日志类型作为路由键在全链的出现点——子规则 normalize 值、
addFields 绑定、子规则名（含 description）、入口路由条件（conditionMatch /
redirect case）、入口 properties（日志类型 sample 与解析规则链 sample）。
改值＝全链一致改；新值撞车拒绝；引用型拒绝；整单拒绝不降级。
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
SKILLS = ROOT / "skills" / "parser-skills"
for path in (
    str(ROOT),
    str(ROOT / "tests"),
    str(SKILLS),
    str(SKILLS / "field-adjust" / "scripts"),
):
    if path not in sys.path:
        sys.path.insert(0, path)

import update_fields  # noqa: E402
from field_adjust_helpers import norm_entry  # noqa: E402

OLD = "防人司"
NEW = "防火墙"


def log_type_entry(logtype, result=None):
    """白板子规则的日志类型 normalize 条目（同形夹具，单一事实源＝rule_gen.make_log_type_entry）。"""
    return {
        "mappings": [],
        "field": "log_type",
        "sim": True,
        "result": [logtype] if result is None else result,
        "info": None,
        "entity": "日志",
        "required": False,
        "core": False,
        "value": "",
        "index": "日志类型",
    }


def sub_rule(name, logtype, *, with_addfields=True):
    """白板子规则同形夹具（日志内容 sample 用正确值，模拟「手滑只在判定写错」）。"""
    filters = []
    if with_addfields:
        filters.append(
            {"name": "addFields", "id": "", "fields": {"日志类型": logtype}}
        )
    return {
        "id": "sub-uuid-1",
        "name": name,
        "description": name,
        "sample": f"日志头 {NEW} body",
        "parser": {"name": "orgRegex", "subResolver": 1, "filter": filters},
        "normalize": [
            norm_entry("original_log", [f'日志头 {NEW} {{"a":1}}']),
            log_type_entry(logtype),
        ],
        "properties": [],
    }


def entry_rule(logtypes, sub_names, *, case_style="condition"):
    """白板入口规则同形夹具（conditionMatch / redirect 两种路由条件形态）。"""
    if case_style == "condition":
        route_filter = {
            "name": "conditionMatch",
            "id": "",
            "cases": [
                {
                    "value": f"original_log like '{lt}'",
                    "rule": None,
                    "name": "case",
                    "id": "",
                }
                for lt in logtypes
            ],
        }
    else:
        route_filter = {
            "name": "redirect",
            "id": "",
            "cases": [
                {
                    "value": lt,
                    "rule": {"fields": ["test"], "name": "removeFields", "id": ""},
                    "name": "case",
                    "id": "",
                }
                for lt in logtypes
            ],
        }
    return {
        "id": "entry",
        "name": "入口规则_20261207",
        "description": "入口规则_20261207",
        "sample": "#next#".join("某日志行 body" for _ in logtypes),
        "parser": {
            "name": "orgRegex",
            "subResolver": 0,
            "filter": [
                {
                    "name": "addFields",
                    "id": "additional_fields_filter",
                    "fields": {"product": "", "event_name": "", "event_level": "", "log_vendor": ""},
                },
                route_filter,
            ],
        },
        "normalize": [norm_entry("original_log", []), log_type_entry("", result=[])],
        "properties": [
            {
                "name": "日志类型",
                "key": "log_type",
                "sample": list(logtypes),
                "sim": True,
                "entity": "日志",
            },
            {
                "name": "解析规则链",
                "key": "rule_name_list",
                "sample": [f"[{n}]" for n in sub_names],
            },
        ],
    }


def kv_entry_rule(logtypes, feature_field, sub_names):
    """纯 KV 入口规则夹件：路由条件按特征字段 like '{logtype}'。"""
    rule = entry_rule(logtypes, sub_names)
    rule["parser"]["filter"][1]["cases"] = [
        {
            "value": f"{feature_field} like '{lt}'",
            "rule": None,
            "name": "case",
            "id": "",
        }
        for lt in logtypes
    ]
    return rule


class UpdateLogTypeCoreTest(unittest.TestCase):
    """update_log_type() 纯函数核心行为：全链一致改。"""

    def test_full_chain_update(self):
        data = [
            sub_rule(f"{OLD}_特征_json_子规则", OLD),
            entry_rule([OLD], [f"{OLD}_特征_json_子规则"]),
        ]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        sub, entry = result["data"][0], result["data"][1]
        # 子规则：改名 + description + normalize 值 + addFields 绑定
        self.assertEqual(sub["name"], f"{NEW}_特征_json_子规则")
        self.assertEqual(sub["description"], f"{NEW}_特征_json_子规则")
        lt_entry = next(e for e in sub["normalize"] if e["index"] == "日志类型")
        self.assertEqual(lt_entry["result"], [NEW])
        binding = next(
            f for f in sub["parser"]["filter"] if f.get("name") == "addFields" and f.get("id") == ""
        )
        self.assertEqual(binding["fields"]["日志类型"], NEW)
        # original_log 样本（真实日志内容，含正确值）不动
        self.assertIn(NEW, sub["normalize"][0]["result"][0])
        self.assertNotIn(OLD, sub["normalize"][0]["result"][0])
        # 入口：路由条件 + properties 两处
        case = entry["parser"]["filter"][1]["cases"][0]
        self.assertEqual(case["value"], f"original_log like '{NEW}'")
        self.assertEqual(entry["properties"][0]["sample"], [NEW])
        self.assertEqual(
            entry["properties"][1]["sample"], [f"[{NEW}_特征_json_子规则]"]
        )
        # 全数据不再有旧值残留（除真实日志内容外——本夹具日志内容本就用新值）
        dumped = json.dumps(result["data"], ensure_ascii=False)
        self.assertNotIn(OLD, dumped)

    def test_pure_json_subrule_no_addfields(self):
        data = [sub_rule(f"{OLD}_特征_json_子规则", OLD, with_addfields=False)]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        sub = result["data"][0]
        self.assertEqual(sub["name"], f"{NEW}_特征_json_子规则")
        lt_entry = next(e for e in sub["normalize"] if e["index"] == "日志类型")
        self.assertEqual(lt_entry["result"], [NEW])

    def test_redirect_case_exact_value(self):
        data = [
            sub_rule(f"{OLD}_kv_子规则", OLD),
            entry_rule([OLD], [f"{OLD}_kv_子规则"], case_style="redirect"),
        ]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        entry = result["data"][1]
        case = entry["parser"]["filter"][1]["cases"][0]
        self.assertEqual(case["value"], NEW)
        # redirect case 的 rule 节点不动
        self.assertEqual(case["rule"], {"fields": ["test"], "name": "removeFields", "id": ""})

    def test_kv_condition_match_by_feature_field(self):
        data = [
            sub_rule(f"{OLD}_kv_子规则", OLD),
            kv_entry_rule([OLD], "syslog_type", [f"{OLD}_kv_子规则"]),
        ]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        entry = result["data"][1]
        case = entry["parser"]["filter"][1]["cases"][0]
        self.assertEqual(case["value"], f"syslog_type like '{NEW}'")

    def test_other_logtypes_untouched(self):
        other = "VPN"
        data = [
            sub_rule(f"{OLD}_特征_json_子规则", OLD),
            sub_rule(f"{other}_特征_json_子规则", other),
            entry_rule([OLD, other], [f"{OLD}_特征_json_子规则", f"{other}_特征_json_子规则"]),
        ]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        vpn_sub = result["data"][1]
        self.assertEqual(vpn_sub["name"], f"{other}_特征_json_子规则")
        entry = result["data"][2]
        self.assertEqual(entry["properties"][0]["sample"], [NEW, other])
        cases = entry["parser"]["filter"][1]["cases"]
        self.assertEqual(cases[0]["value"], f"original_log like '{NEW}'")
        self.assertEqual(cases[1]["value"], f"original_log like '{other}'")

    def test_no_rename_for_plain_name(self):
        # 手工 add 过日志类型的子规则：名字不含旧值 → 只改值不改名
        manual = sub_rule("某厂_manual_子规则", OLD)
        data = [manual, entry_rule([OLD], ["某厂_manual_子规则"])]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        sub = result["data"][0]
        self.assertEqual(sub["name"], "某厂_manual_子规则")
        lt_entry = next(e for e in sub["normalize"] if e["index"] == "日志类型")
        self.assertEqual(lt_entry["result"], [NEW])
        # 解析规则链引用的名字未变
        self.assertEqual(
            result["data"][1]["properties"][1]["sample"], ["[某厂_manual_子规则]"]
        )

    def test_no_entry_rule_noted_in_message(self):
        data = [sub_rule(f"{OLD}_特征_json_子规则", OLD)]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "success")
        self.assertIn("入口", result["message"])

    def test_rename_name_exactly_old(self):
        # 名字恰等于旧值（票面「旧值开头」字面）→ 改为新值
        entity = sub_rule(OLD, OLD)
        result = update_fields.update_log_type([entity], OLD, NEW)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"][0]["name"], NEW)

    def test_rename_description_prefix(self):
        # description 以旧值开头但不等于子规则名 → 同规则前缀替换
        entity = sub_rule(f"{OLD}_特征_json_子规则", OLD)
        entity["description"] = f"{OLD}_备注说明"
        result = update_fields.update_log_type([entity], OLD, NEW)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"][0]["description"], f"{NEW}_备注说明")

    def test_properties_string_sample_synced(self):
        # 字符串形态 sample（非平台真实形态）等值即同步
        entry = entry_rule([OLD], [f"{OLD}_特征_json_子规则"])
        entry["properties"][0]["sample"] = OLD
        result = update_fields.update_log_type(
            [sub_rule(f"{OLD}_特征_json_子规则", OLD), entry], OLD, NEW
        )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"][1]["properties"][0]["sample"], NEW)

    def test_input_not_mutated(self):
        import copy

        data = [
            sub_rule(f"{OLD}_特征_json_子规则", OLD),
            entry_rule([OLD], [f"{OLD}_特征_json_子规则"]),
        ]
        snapshot = copy.deepcopy(data)
        update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(data, snapshot)


class UpdateLogTypeGuardTest(unittest.TestCase):
    """守卫链：任一命中整单拒绝，稳定错误码。"""

    def test_old_not_found_lists_existing(self):
        data = [sub_rule(f"{NEW}_特征_json_子规则", NEW)]
        result = update_fields.update_log_type(data, OLD, "新值")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "field_not_found")
        self.assertIn(NEW, result["message"])

    def test_new_value_conflict(self):
        data = [
            sub_rule(f"{OLD}_特征_json_子规则", OLD),
            sub_rule(f"{NEW}_特征_json_子规则", NEW),
        ]
        result = update_fields.update_log_type(data, OLD, NEW)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "field_conflict")
        self.assertIn(NEW, result["message"])

    def test_conflict_hit_entity_holding_new(self):
        # 病态形态：命中子规则自身同时持有新旧两值 → 改后将出现重复新值，拦截
        entity = sub_rule(f"{OLD}_特征_json_子规则", OLD)
        entity["normalize"].append(log_type_entry(NEW))
        result = update_fields.update_log_type([entity], OLD, NEW)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "field_conflict")

    def test_from_equals_to_rejected(self):
        result = update_fields.update_log_type([], OLD, OLD)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "invalid_input")

    def test_empty_value_rejected(self):
        result = update_fields.update_log_type([], OLD, "")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "invalid_input")

    def test_ref_value_rejected(self):
        result = update_fields.update_log_type([], OLD, "%{feature}")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "invalid_input")

    def test_empty_data_rejected(self):
        result = update_fields.update_log_type([], OLD, NEW)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["code"], "invalid_input")


class UpdateCliTest(unittest.TestCase):
    """文件契约端到端：--from/--to、缺省产物名、守卫退出码。"""

    def _write(self, entities):
        fd = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(entities, fd, ensure_ascii=False)
        fd.close()
        return Path(fd.name)

    def test_cli_success_default_output(self):
        src = self._write(
            [
                sub_rule(f"{OLD}_特征_json_子规则", OLD),
                entry_rule([OLD], [f"{OLD}_特征_json_子规则"]),
            ]
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = update_fields.main(
                ["--input", str(src), "--from", OLD, "--to", NEW, "--no-export"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["status"], "success")
        out = Path(payload["output"])
        self.assertEqual(out.name, f"{src.stem}_modified.json")
        self.assertTrue(out.exists())
        updated = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(updated[0]["name"], f"{NEW}_特征_json_子规则")
        src.unlink()
        out.unlink()

    def test_cli_guard_exit_1(self):
        src = self._write([sub_rule(f"{NEW}_特征_json_子规则", NEW)])
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = update_fields.main(
                ["--input", str(src), "--from", OLD, "--to", "新值", "--no-export"]
            )
        self.assertEqual(code, 1)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["status"], "error")
        self.assertEqual(payload["code"], "field_not_found")
        src.unlink()


if __name__ == "__main__":
    unittest.main()
