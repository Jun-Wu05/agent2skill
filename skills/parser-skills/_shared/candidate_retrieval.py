"""标准字段候选检索：纯词法打分产出 Top-K 附元数据候选（零网络、零第三方依赖）。

召回与排序（全部确定性）：
1. 精确层——目录查找索引（规范化名/紧凑名/中文系统属性名/中文别名），命中
   置顶 sim=1.0；嵌套字段名（含 ``.``）另走去前缀变体精确匹配；
2. 查询侧中文别名桥接——查询串恰好是同义词表某键的中文别名时（如「源IP」
   是 ``src_ip`` 键的别名），把该键并入查询信号（展开 token / 中文别名 /
   标签 / 精确查找），弥补中文查询进不了英文展开链的缺口；
3. 词法层——查询端（英文缩写展开 + 中文别名 + 标签）与索引端（展开英文名 +
   标签 + 系统属性名内的中文别名 + 描述关键词）求 Jaccard 重叠；
4. 字符层——紧凑名与中文系统属性名的字符相似度（2-gram Dice），作为词法
   零重叠时的兜底。

排序键：精确层优先 → 英文 token 重叠数降序 → 相似度分（max(Jaccard, 字符
相似)）降序 → 名称字典序——同重叠数的并列裁决用相似度分而非单独 Jaccard。
各信号的标定结论与被否决的替代方案（加权融合、家族 cap、相对截断）见
票 #25 评论区与 tests/data/field_mapping_eval/README.md。低于阈值（0.15，
2-gram Dice 量纲）的词法/字符候选丢弃。映射目标黑名单字段在候选阶段即被
排除，任何层都不出现。

值先验（WS2，票 #24）：调用方把字段的值画像样本交给
``detect_value_prior`` 探测类型（IP / 数值），再把结果作为 ``value_prior``
传入 ``retrieve``——同重叠数的词法候选里，目录属性类型与先验匹配者排前。
缺省 ``None`` 时排序与无先验完全一致。标定结论（考试卷全量）：仅 IP 与
数值探测有效；枚举小基数探测有害（预览值样本不足）；「加分上限」「名字
信号强时不启用」均被否定——见票 #24 评论区。

agent 提名通道（WS3，票 #23）：``resolve_standard_field`` 对宿主 agent 的
提名单做确定性校验（目录外自造名 / 映射目标黑名单即拒）；
``merge_agent_candidates`` 把合法提名以 ``source="agent"`` 追加在词法候选
之后（只补空不夺位，去重、每字段至多 cap 个）。缺省不启用——候选列表
不含 agent 候选时行为与 WS3 之前完全一致。标定结论（考试卷全量）：触发
信号＝候选单无精确层命中（唯一能圈住 96.8% 缺失人口的信号）；目录摘要＝
全量按对象分组渲染（按字段对象过滤的摘要丢一半以上答案且总阅读量反增
15 倍，被考试卷否定）——见票 #23 评论区。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping, Sequence

from .standard_catalog import (
    MAPPING_EXCLUDED_STANDARD_FIELDS,
    StandardField,
    StandardFieldCatalog,
    compact_field_name,
    normalize_field_name,
)

#: 词法/字符候选的相似度下限，低于该值的候选丢弃（低于精确层的兜底信号）。
#: 2-gram Dice 量纲，考试卷全量标定（B 卷在 0.15 达峰、C 卷进入平台；与旧
#: difflib 阈值数值巧合相同，非沿用——票 #25 步骤② 标定结论）。
LEXICAL_SIMILARITY_THRESHOLD = 0.15

#: 字符相似度 n-gram 阶数：2-gram。3-gram 照搬长文本惯例，对 3–10 字符的
#: 短字段名过于苛刻（考试卷实测 C 卷回退）；2-gram 对短名与 CJK 更宽容，
#: B/C 两卷与速度全面占优。
_CHAR_NGRAM_SIZE = 2

#: 默认候选数上限。
DEFAULT_TOP_K = 10

#: 值先验探测：IPv4 与纯整数（标定口径，票 #24——枚举小基数探测因预览值
#: 样本不足被否定，不设该分支）。
_VALUE_PRIOR_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_VALUE_PRIOR_INT_RE = re.compile(r"^-?\d+$")

#: 数值先验对齐的目录属性类型（整型/长整型/浮点数同为数值形态）。
_NUMERIC_DATA_TYPES = frozenset({"整型", "长整型", "浮点数"})

#: 描述参与关键词提取的截断长度。
_MAX_DESCRIPTION_LENGTH = 200

_ASCII_WORD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*")
_CJK_RANGE = ("\u4e00", "\u9fff")
#: expansion 输出的归一化切分（连字符/空格/下划线），配合小写保证两端 token 对称。
_EXPANSION_SPLIT_RE = re.compile(r"[\s\-_]+")


@dataclass(frozen=True, slots=True)
class Candidate:
    """一条标准字段候选（附目录元数据）。"""

    name: str
    score: float
    field_name: str
    by_stripped: str
    exact: bool
    object: str
    data_type: str
    description: str
    enum_whitelist: tuple[str, ...]
    #: 候选来源：``lexical``（词法检索）/ ``agent``（WS3 提名通道合并，只补
    #: 空不夺位——追加在词法候选之后）。缺省 ``lexical``，行为与 WS3 前一致。
    source: str = "lexical"

    def as_dict(self) -> dict:
        """转为 JSON 友好的字典（枚举白名单转 list）。"""
        return {
            "name": self.name,
            "score": self.score,
            "field_name": self.field_name,
            "by_stripped": self.by_stripped,
            "object": self.object,
            "type": self.data_type,
            "description": self.description,
            "enum_whitelist": list(self.enum_whitelist),
            "source": self.source,
        }


def split_field_tokens(field_name: str) -> list[str]:
    """把 camelCase / kebab / snake 书写的字段名拆为小写 token 列表。"""
    name = field_name.replace("-", "_")
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return [token for token in name.split("_") if token]


def expand_field_name(field_name: str, synonyms: Mapping[str, Mapping]) -> str:
    """按同义词表把缩写 token 展开为全称（token 级查 en，整名复合 key 回退）。

    输出统一归一化：全小写、按连字符/空格/下划线拆 token。同义词表 en 值
    存在 ``User-Agent`` 这类 HTTP 头风格形态，camelCase token 也带原始大小写，
    不归一会令查询端与索引端 token 集不对称（如 userAgent 端 ``Agent`` 对
    http_ua 端 ``agent`` 不重叠），词法重叠信号失效。
    """
    tokens = split_field_tokens(field_name)
    expanded = []
    for token in tokens:
        entry = synonyms.get(token.lower())
        expanded.append(entry.get("en") or token if entry else token)
    full_entry = synonyms.get("_".join(tokens).lower())
    if full_entry and full_entry.get("en"):
        expanded.append(full_entry["en"])
    normalized: list[str] = []
    for piece in expanded:
        normalized.extend(
            part.lower() for part in _EXPANSION_SPLIT_RE.split(str(piece)) if part
        )
    return " ".join(normalized)


def generate_field_tags(
    field_name: str, tag_rules: Mapping[str, Sequence[str]]
) -> list[str]:
    """token 级匹配标签关键词集合（任一 token 命中即打标，防子串误伤）。"""
    if not tag_rules:
        return []
    tokens = set(token.lower() for token in split_field_tokens(field_name))
    tags: set[str] = set()
    for tag, keywords in tag_rules.items():
        if tokens & set(keywords):
            tags.add(tag)
    return sorted(tags)


def collect_zh_synonyms(field_name: str, synonyms: Mapping[str, Mapping]) -> list[str]:
    """收集各 token 与整名复合 key 对应的中文别名（去重保序）。"""
    tokens = split_field_tokens(field_name)
    zh_list: list[str] = []
    seen: set[str] = set()

    def _add(entry: Mapping) -> None:
        for zh in entry.get("zh", ()):
            if zh and zh not in seen:
                zh_list.append(str(zh))
                seen.add(zh)

    for token in tokens:
        entry = synonyms.get(token.lower())
        if entry:
            _add(entry)
    full_entry = synonyms.get("_".join(tokens).lower())
    if full_entry:
        _add(full_entry)
    return zh_list


def strip_field_prefix(name: str) -> list[str]:
    """为嵌套字段名（含 ``.``）生成去前缀变体（去一层、至多两层，不含原名）。"""
    parts = name.split(".")
    if len(parts) <= 1:
        return []
    variants = [".".join(parts[1:])]
    if len(parts) > 2:
        variants.append(".".join(parts[2:]))
    return variants


def _is_cjk(char: str) -> bool:
    return _CJK_RANGE[0] <= char <= _CJK_RANGE[1]


def _description_keywords(description: str) -> set[str]:
    """描述中的英文单词（小写）；中文描述由系统属性名侧的别名/字符层承担。"""
    text = description[:_MAX_DESCRIPTION_LENGTH]
    return set(word.lower() for word in _ASCII_WORD_RE.findall(text))


def _ngrams(text: str) -> set[str]:
    """字符 n-gram 集合；短于 n 的串退化为整串单 gram。"""
    if len(text) < _CHAR_NGRAM_SIZE:
        return {text} if text else set()
    return {
        text[i : i + _CHAR_NGRAM_SIZE]
        for i in range(len(text) - _CHAR_NGRAM_SIZE + 1)
    }


def _dice(left: str, right: str) -> float:
    """字符 n-gram Dice 系数（替代 difflib.SequenceMatcher：快约 3.5 倍）。"""
    grams_left, grams_right = _ngrams(left), _ngrams(right)
    if not grams_left or not grams_right:
        return 0.0
    return 2 * len(grams_left & grams_right) / (len(grams_left) + len(grams_right))


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union)


def detect_value_prior(values: Sequence[str]) -> frozenset[str]:
    """值画像样本 → 候选类型先验（目录属性类型名集合；无信号返回空集）。

    探测规则（票 #24 考试卷标定，B 卷 P@10 +2.07pp 的口径）：
    - IP：过半去重值匹配 IPv4 → ``{"IP"}``；
    - 数值：全部去重值为纯整数 → 整型/长整型/浮点数集合；
    - 其余（含空样本）→ 空集（无先验）。

    ``retrieve(value_prior=...)`` 只在词法层同重叠数组内把类型匹配者提前
    （精确层与阈值过滤不受影响）；缺省 None 时行为与无先验完全一致。
    """
    distinct = list(dict.fromkeys(str(v) for v in values if str(v) != ""))
    if not distinct:
        return frozenset()
    ip_hits = sum(1 for v in distinct if _VALUE_PRIOR_IP_RE.match(v))
    if ip_hits >= max(1, len(distinct) // 2):
        return frozenset({"IP"})
    if all(_VALUE_PRIOR_INT_RE.match(v) for v in distinct):
        return _NUMERIC_DATA_TYPES
    return frozenset()


def resolve_standard_field(
    name: str, catalog: StandardFieldCatalog
) -> StandardField | None:
    """agent 提名名 → 目录记录；目录外自造名或映射目标黑名单即拒（None）。

    黑名单成员（事件名称/事件级别/日志类型/威胁类型）在目录内合法但由
    各自专属链路持有，字段映射不许占用——目录解析通过不代表允许映射。
    """
    record = catalog.lookup(name)
    if record is None or record.system_property_name in (
        MAPPING_EXCLUDED_STANDARD_FIELDS
    ):
        return None
    return record


def merge_agent_candidates(
    candidates: Sequence[Candidate],
    nominated: Sequence[str],
    catalog: StandardFieldCatalog,
    cap: int = 3,
) -> tuple[list[Candidate], dict]:
    """把 agent 提名合并进候选列表——只补空不夺位（WS3，票 #23）。

    规则（全部确定性）：逐个校验提名（``resolve_standard_field``）——目录
    外/黑名单拒绝并记入 ``rejected``；**解析后的 system_property_name**
    与既有候选（词法或已合并）重名者去重记入 ``deduped``（按解析后名比对：
    提名抄英文名/别名时与词法中文候选同指一个标准字段，不得重复追加）；
    合法新名按提名顺序构造 ``source="agent"`` 的候选追加在列表尾部，至多
    ``cap`` 个，超出者记入 ``over_cap``（不中断遍历——后续提名的
    拒绝/去重照常报告）。词法候选的顺序与内容原样保留。

    返回 ``(合并后列表, 报告)``；报告 ``{"accepted": [...], "rejected":
    [...], "deduped": [...], "over_cap": [...]}`` 供收口审计与评测统计
    （deduped 记原始提名名，其余记解析后标准名）。
    """
    merged = list(candidates)
    existing = {candidate.name for candidate in merged}
    accepted: list[str] = []
    rejected: list[str] = []
    deduped: list[str] = []
    over_cap: list[str] = []
    for name in nominated:
        name = str(name).strip()
        if not name:
            continue
        record = resolve_standard_field(name, catalog)
        if record is None:
            rejected.append(name)
            continue
        canonical = record.system_property_name
        if canonical in existing:
            deduped.append(name)
            continue
        if len(accepted) >= max(cap, 0):
            over_cap.append(canonical)
            continue
        enum_whitelist = (
            tuple(v.strip() for v in record.enum_values.split(",") if v.strip())
            if record.enum_values
            else ()
        )
        merged.append(
            Candidate(
                name=canonical,
                score=0.0,
                field_name=record.field_name,
                by_stripped="",
                exact=False,
                object=record.objects.split(",")[0].strip(),
                data_type=record.data_type,
                description=record.description,
                enum_whitelist=enum_whitelist,
                source="agent",
            )
        )
        accepted.append(canonical)
        existing.add(canonical)
    return merged, {
        "accepted": accepted,
        "rejected": rejected,
        "deduped": deduped,
        "over_cap": over_cap,
    }


class CandidateRetriever:
    """对一份目录实例批量检索候选（索引端 token 集只预计算一次）。"""

    def __init__(self, catalog: StandardFieldCatalog) -> None:
        self._catalog = catalog
        self._synonyms = catalog.synonyms
        self._tag_rules = catalog.tag_rules
        self._records = [
            field
            for field in catalog.fields
            if field.system_property_name not in MAPPING_EXCLUDED_STANDARD_FIELDS
        ]
        all_zh_aliases = {
            alias
            for entry in catalog.synonyms.values()
            for alias in entry.get("zh", ())
            if alias
        }
        self._alias_to_key: dict[str, str] = {}
        for key, entry in catalog.synonyms.items():
            for alias in entry.get("zh", ()):
                if alias and alias not in self._alias_to_key:
                    self._alias_to_key[alias] = key
        self._record_tokens: dict[int, set[str]] = {}
        self._record_expanded: dict[int, set[str]] = {}
        for position, field in enumerate(self._records):
            expanded = set(expand_field_name(field.field_name, self._synonyms).split())
            self._record_expanded[position] = expanded
            tokens = set(expanded)
            tokens.update(generate_field_tags(field.field_name, self._tag_rules))
            tokens.update(
                alias
                for alias in all_zh_aliases
                if alias in field.system_property_name
            )
            tokens.update(_description_keywords(field.description))
            self._record_tokens[position] = tokens

    def retrieve(
        self,
        field_name: str,
        top_k: int = DEFAULT_TOP_K,
        value_prior: frozenset[str] | None = None,
    ) -> list[Candidate]:
        """检索一个原始字段名的 Top-K 候选（确定性）。

        ``value_prior``（``detect_value_prior`` 的产物）给定时，同重叠数的
        词法层候选中目录属性类型匹配者排前；缺省 None 行为与无先验一致。
        """
        if not field_name:
            return []

        # 查询侧中文别名桥接：查询串恰为同义词表某键的中文别名时并入该键
        bridge_key = self._alias_to_key.get(field_name)
        effective_names = [field_name] + ([bridge_key] if bridge_key else [])

        scored: dict[int, dict] = {}

        # 精确层：原名查找（规范化/紧凑/中文系统名/中文别名四路索引）
        for name in effective_names:
            exact = self._catalog.lookup(name)
            if exact is not None and self._not_excluded(exact):
                position = self._position_of(exact)
                if position not in scored:
                    scored[position] = {"score": 1.0, "by_stripped": "", "tier": 0}

        # 去前缀变体精确层
        for variant in strip_field_prefix(field_name):
            hit = self._catalog.lookup(variant)
            if hit is None or not self._not_excluded(hit):
                continue
            position = self._position_of(hit)
            if position not in scored:
                scored[position] = {"score": 1.0, "by_stripped": variant, "tier": 0}

        # 词法 + 字符层
        query_tokens: set[str] = set()
        query_expanded: set[str] = set()
        for name in effective_names:
            expanded_tokens = set(expand_field_name(name, self._synonyms).split())
            query_expanded.update(expanded_tokens)
            query_tokens.update(expanded_tokens)
            query_tokens.update(generate_field_tags(name, self._tag_rules))
            query_tokens.update(collect_zh_synonyms(name, self._synonyms))
        compact_query = compact_field_name(field_name)
        for position, field in enumerate(self._records):
            if position in scored:
                continue
            jaccard = _jaccard(query_tokens, self._record_tokens[position])
            char_sim = max(
                _dice(compact_query, compact_field_name(field.field_name)),
                _dice(field_name, field.system_property_name),
            )
            sim = max(jaccard, char_sim)
            if sim >= LEXICAL_SIMILARITY_THRESHOLD:
                scored[position] = {"score": sim, "by_stripped": "", "tier": 1}

        # 重排：精确层优先 → token 重叠降序 → 相似度分（max(Jaccard, 字符
        # 相似)）降序 → 名称字典序。标定依据见票 #25 步骤③ 收口。值先验
        # （票 #24）插在重叠数与相似度分之间：同重叠数组内类型匹配者提前；
        # 缺省 None 时先验位恒为 0，排序与无先验完全一致。
        reranked: list[tuple[int, int, int, float, str, int]] = []
        for position, info in scored.items():
            field = self._records[position]
            overlap = len(query_expanded & self._record_expanded[position])
            prior_match = (
                1
                if (
                    value_prior
                    and info["tier"] == 1
                    and field.data_type in value_prior
                )
                else 0
            )
            reranked.append(
                (
                    info["tier"],
                    -overlap,
                    -prior_match,
                    -info["score"],
                    field.system_property_name,
                    position,
                )
            )
        reranked.sort()

        candidates: list[Candidate] = []
        for _, _, _, _, _, position in reranked[: max(top_k, 0)]:
            field = self._records[position]
            info = scored[position]
            enum_whitelist = (
                tuple(v.strip() for v in field.enum_values.split(",") if v.strip())
                if field.enum_values
                else ()
            )
            candidates.append(
                Candidate(
                    name=field.system_property_name,
                    score=round(info["score"], 4),
                    field_name=field.field_name,
                    by_stripped=info["by_stripped"],
                    exact=info["tier"] == 0,
                    object=field.objects,
                    data_type=field.data_type,
                    description=field.description,
                    enum_whitelist=enum_whitelist,
                )
            )
        return candidates

    def _not_excluded(self, field: StandardField) -> bool:
        return field.system_property_name not in MAPPING_EXCLUDED_STANDARD_FIELDS

    def _position_of(self, field: StandardField) -> int:
        for position, item in enumerate(self._records):
            if item is field:
                return position
        raise KeyError(field.system_property_name)


def retrieve_candidates(
    field_name: str,
    catalog: StandardFieldCatalog,
    top_k: int = DEFAULT_TOP_K,
    value_prior: frozenset[str] | None = None,
) -> list[Candidate]:
    """单字段检索便捷入口（批量场景请复用 CandidateRetriever 实例）。"""
    return CandidateRetriever(catalog).retrieve(field_name, top_k, value_prior)
