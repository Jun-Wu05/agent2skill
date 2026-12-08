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

## 基线快照（v0.18.2 检索器 = WS1 步骤①②③，2026-12-08）

| 卷 | 规模 | 指标 |
|---|---|---|
| B 卷 无歧义（检索层） | 1,300 题 | P@10 = **0.5731**，MRR = 0.4134，P@1 = 0.3454 |
| C 卷 一词多义（召回上限） | 576 组合 | P@10 = **0.2517**，MRR = 0.1390 |
| A 卷 目录自检 | 621 字段 | rank1 率 = **0.9984**（1 个失败，见已知问题） |
| 覆盖率 | 6,982 对 | 漂移 814 对（11.66%，不计分） |

版本沿革：v0.16.0（WS0 收口）B 0.5285 / C 0.2274 → v0.18.0（步骤① expansion
归一化，`userAgent→HTTP用户代理` 修复进 Top-1）B 0.5400 / C 0.2344 →
v0.18.1（步骤② 字符层换 2-gram Dice）B 0.5477 / C 0.2431 → v0.18.2
（步骤③ 并列裁决键换相似度分）B 0.5731 / C 0.2517。

步骤③ 标定结论（票 #25）：原设计的「token 重叠 + Jaccard 加权融合」与
「词根家族 cap」均被考试卷否定——Jaccard 混入主键无增益（W∈[0.2,0.8] 与
旧序完全打平），家族 cap 任何取值都有害（正解常在强势族内，cap=2 时 C 卷
0.2031）。实测增益来自**同重叠数并列裁决键**从 Jaccard 换成相似度分
max(Jaccard, 字符相似)：字符最像查询的候选不再被 Jaccard 裁决压底。
步骤① 9 例存档现状：3 例回榜（攻击载荷 rank9、HTTP请求头 rank2、
HTTP协议版本 rank9），其余 6 例根因是词表桥接缺口（如 email→mail）与
一词多义召回上限，属词汇演进/后续步骤范畴，记录在票 #25。

门禁抽样口径（步骤② 修订）：B/C 卷抽样 80→**300** 题——80 题时四个指标同时
做 ≥ 断言，小样本噪声对真实改进的误杀率过高（步骤② 实测：2-gram Dice 在
全量与 300 题上全面占优，却在 80 题上被卡红）。重定基线以 difflib@300 为
对照（B 0.5408/0.3792、C 0.2645/0.1518），2-gram Dice@300 四项全优
（B 0.5536/0.3825、C 0.2810/0.1582），棘轮只升不降成立。

## 已知问题

1. **`server_name` 目录自检 rank 2**（A 卷唯一失败）：词表把 `server_name` 同时
   视作 `host_name` 的中文别名条目，查询触发别名桥接后「主机名称」与「服务器名称」
   同为精确层候选、平局裁决前者胜出——词表级歧义（词汇演进范畴），非检索代码 bug，
   不在本地图范围处理；
2. **门禁抽样口径**：样本（现 300 题，见基线快照节的修订说明）从考试卷全部
   唯一字段名（与目录无关）按种子抽取，资产目录改动后应重跑评测并更新基线。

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
