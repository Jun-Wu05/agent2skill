# 字段映射评测考试卷（WS0）

parser-skills 字段映射候选检索（`_shared/candidate_retrieval.py`）的评测基线与回归门禁。
配套 issue：地图 #21「字段映射准确率提升（WS0–WS5）」子票 #22。

## 数据来源与口径

- **主料**：`D:\Agent\agent_design\toolswithagent\archive\testdata\标准字段测试数据\data\`
  7 份工作台时代已映射配置（EDR/IPS/NDR×2/waf/抗ddos/防火墙），**用户确认为标准答案**；
- 每条映射对 = 子规则 normalize 条目的 `index`（原始字段）× `field`（标准字段英文名），
  `field` 留白的条目是故意未映射，不进考卷；
- **一词多义口径**：字段名在全量映射对中答案集合 >1（195 个，11.8%）——检索层考题
  只用无歧义子集，一词多义子集是上下文协同考题（WS4 验收主力）；
- **目录代差**：答案在当前资产目录（625 条，用户整理的平台常见字段）解析不到的
  814 对（11.7%）**留在卷内但不计分**，只在覆盖率里报数（用户裁决：目录为唯一权威，
  真题向目录看齐）。

## 文件

| 文件 | 作用 |
|---|---|
| `annotations.jsonl` | 考试卷（6,982 对，冻结数据集） |
| `build_annotations.py` | 考卷构建器（从主料再生成，稳定排序可复现） |
| `baseline_metrics.json` | 门禁基线（全量指标 + 种子抽样门禁指标，棘轮式只升不降） |
| `analyze_retrospective.py` | 回溯对比实验（附带，见下） |

评测脚本在技能内：`skills/parser-skills/field-mapping/scripts/eval_retrieval.py`；
门禁测试在 `tests/test_candidate_retrieval_eval.py`。

## 用法

```powershell
# 再生成考卷（仅主料变动时）
python tests/data/field_mapping_eval/build_annotations.py

# 全量评测 + 更新基线（检索行为或资产目录改动后；基线值只许升不许降）
python skills/parser-skills/field-mapping/scripts/eval_retrieval.py `
    --annotations tests/data/field_mapping_eval/annotations.jsonl `
    --report <逐字段明细.json> `
    --baseline-out tests/data/field_mapping_eval/baseline_metrics.json

# 回归门禁（随全量测试跑）
python -m pytest tests/test_candidate_retrieval_eval.py -v
```

## 基线快照（v0.18.0 检索器 = WS1 步骤① expansion 归一化，2026-12-08）

| 卷 | 规模 | 指标 |
|---|---|---|
| B 卷 无歧义（检索层） | 1,300 题 | P@10 = **0.5400**，MRR = 0.3852，P@1 = 0.3208 |
| C 卷 一词多义（召回上限） | 576 组合 | P@10 = **0.2344**，MRR = 0.1310 |
| A 卷 目录自检 | 621 字段 | rank1 率 = **0.9984**（1 个失败，见已知问题） |
| 覆盖率 | 6,982 对 | 漂移 814 对（11.66%，不计分） |

上一版基线（v0.16.0 检索器，WS0 收口时）：B 卷 P@10=0.5285 / MRR=0.3669，
C 卷 P@10=0.2274。WS1 步骤①（expansion 输出归一化）总体全升；`userAgent →
HTTP用户代理` 已修复进 Top-1（门禁测试已翻绿为断言命中）。步骤① 存档的
9 个掉出 Top-10 案例（同族候选上位挤掉榜尾正解，「token 重叠单信号独大」
显形）记在票 #25，WS1 步骤③（家族 cap）后复测。

## 已知问题

1. **`server_name` 目录自检 rank 2**（A 卷唯一失败）：词表把 `server_name` 同时
   视作 `host_name` 的中文别名条目，查询触发别名桥接后「主机名称」与「服务器名称」
   同为精确层候选、平局裁决前者胜出——词表级歧义（词汇演进范畴），非检索代码 bug，
   不在本地图范围处理；
2. **门禁抽样口径**：样本从考试卷全部唯一字段名（与目录无关）按种子抽取，
   资产目录改动后应重跑评测并更新基线。

## 回溯实验（附带：量化离线化损失）

数据：`archive/testdata/logtype/测试结果回溯/202606/20260629/字段映射_20260629_154421.xlsx`
（449 行，含当年 embedding 检索 Top3 快照）。对其中「匹配成功」且答案在当前目录
可解析的 282 行：

| 检索方式 | 答案进 Top3 | 答案进 Top10 |
|---|---|---|
| 当年 embedding 检索（快照） | 100%（成功行的定义使然） | — |
| 当前纯词法检索 | **57.8%** | **75.9%** |

解读：当年 embedding 链路成功映射的字段，纯词法检索有约 1/4 挡在 Top-10 之外
（收口只认候选单内名字，召回质量即映射上限）——这是 WS3（agent 提名通道补语义
召回）必要性的直接实证。注意口径为「embedding 成功行」上的条件对比，词法在
这些行上无反超（lexical_only_recovered = 0）。
