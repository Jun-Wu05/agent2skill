---
name: parser-skills
description: 解析规则技能集：从日志数据（Excel）生成解析规则（日志类型分类 → 标准字段映射 → 枚举/威胁类型填充），以及对既有解析规则配置（Base64/JSON/TXT）做字段调整与映射维护。当用户要处理解析规则或日志数据——添加/删除/合并/提取字段、改值、改日志类型、把日志做成解析规则、映射到标准字段、改判/清除字段映射、提取/填充/取消枚举值、威胁类型映射——时使用。
license: MIT
metadata:
  version: "0.20.0"
  status: 五个子模块全部可用（字段调整六子命令 / 日志类型提取 / 标准字段映射 / 枚举提取与填充 / 威胁类型链路）；field-mapping 增 WS3 agent 提名通道（缺省关）
---

# 解析规则技能集（parser-skills）

两条主线：**生成解析规则**（日志数据 Excel → 日志类型分类出白板子规则 → 填标准字段/枚举/威胁类型映射成完整规则）与**调整既有规则**（字段增删改、值映射维护、归属标注改判）。功能按领域概念组织为五个子模块；宿主只注册这一个技能，子模块不单独注册。

## 使用方式

1. 按下表把用户意图路由到子模块；拿不准时先看「消歧边界」。
2. 读该子模块的 guide.md（流程、参数、守卫、错误码都在那里）。
3. 按 guide 执行：宿主 agent 负责语义判断（格式识别、字段/威胁归类、正则生成），scripts/ 下的脚本做确定性校验、变换与写回。

## 子模块路由

| 子模块 | 职责 | 典型意图 | 指南与脚本 |
|---|---|---|---|
| **field-adjust**（字段调整） | 对解析规则配置做字段增删改；六子命令共用 CLI 骨架，守卫链拦截危险操作 | 添加/删除/合并字段；base64 解码；正则提取；改值/改日志类型 | [field-adjust/guide.md](field-adjust/guide.md)，脚本 `field-adjust/scripts/` |
| **log-classification**（日志类型提取） | 日志数据 Excel → 脚本特征统计 → agent 语义归类 → 白板子规则 | 从日志数据生成解析规则；区分/提取日志类型 | [log-classification/guide.md](log-classification/guide.md)，脚本 `log-classification/scripts/` |
| **field-mapping**（标准字段映射） | 白板子规则填标准字段映射成完整规则；入口规则 + 事件标注；手动调整 | 映射到标准字段；填白板；改判/清除字段映射 | [field-mapping/guide.md](field-mapping/guide.md)，脚本 `field-mapping/scripts/` |
| **enum-mapping**（枚举提取与填充） | 枚举值确定性提取与白名单归类填充（orgValue 级合并更新） | 提取枚举值；填充/取消枚举映射 | [enum-mapping/guide.md](enum-mapping/guide.md)，脚本 `enum-mapping/scripts/` |
| **threat-type**（威胁类型链路） | 威胁组子规则的威胁类型分类与三态写回 | 映射到威胁类型；给威胁子规则加威胁类型 | [threat-type/guide.md](threat-type/guide.md)，脚本 `threat-type/scripts/` |

**消歧边界**（不得互换）：

- 「删除字段 X」＝移除整个字段（field-adjust）；「取消 X 的映射」＝只清值映射、字段保留（enum-mapping）；「改判/清除字段映射」＝改归属标注，字段与值映射都不动（field-mapping 手动调整）
- 「正则提取 / 从某字段提取 X」＝按正则生成新字段（field-adjust）；「提取 X 的枚举值」＝枚举提取（enum-mapping）
- 输入是日志数据 Excel、或带「作为/当作/设为日志类型」短语 → log-classification
- 「把 Excel 日志做成解析规则」＝先 log-classification 出白板子规则，再 field-mapping 填映射
- 「映射到威胁类型」＝自动分类链路（threat-type）；用户给**手工威胁映射表**直接填充 → enum-mapping 的填充——两者共用 orgValue 合并语义，可共存
- 手动给子规则指定事件名称/日志类型/威胁类型的**值** → field-adjust 的添加字段；【事件名称】添加自动联动【事件级别】，不支持单独添加事件级别
- 日志类型是路由键保留字段，删除与新增均被拦截——「把日志类型 X 改成 Y」只能走 field-adjust 的改值（全链一致改）；事件名称的修改走 delete+add 两步，不走改值

## 通用约定（所有子模块一致）

- **输入**：配置族文件（Base64 txt / 原生 JSON / TXT，内容为 mapping entities 的 JSON 数组，自动识别解码）或日志数据文件（Excel，第一张工作表须含「原始日志」列）
- **输出**：产物分级（缺省）——①**最终产物**落输入同目录：平台可导入的 Base64 文件（中文名 + 时间戳，如 `字段调整配置_YYYYMMDD_HHMM.txt`；映射链路带「厂商+产品」前缀，如 `360epp_入口规则_20261207_1657.txt`）、日志类型分类 JSON（`日志类型分类_时间戳.json`，不携带源文件名）、字段映射对应表 xlsx；②**中间产物**（特征统计/映射候选/白板子规则 JSON 与 Base64/映射后子规则/入口规则 JSON）缺省写系统临时目录，stdout JSON 摘要（`status` / `message` / 产物路径）照报完整路径，链路衔接不受影响。命名与分级由 `_shared/report.py` 总表统一承担
- **不原地覆盖输入文件**；错误码稳定，失败退出码 1——各子模块的错误码清单见其 guide.md
- **共享底座 `_shared/`**：子模块脚本共用的解码/读取/装配/写回/报告模块，禁止复制；**领域资产 `assets/`**（标准字段.txt、field_synonyms.json、tag_rules.json）只读、随技能目录自包含分发，经 `_shared/standard_catalog.py` 的 `default_assets_dir()` 定位，禁止复制索引或校验逻辑
- 脚本路径相对本技能基目录书写，不依赖会话 cwd
