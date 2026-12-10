"""Four enterprise detectors: SOURCE_CODE, CONTRACT_CLAUSE, AMOUNT and REF (stdlib only, pre-compiled, linear time).

* AMOUNT and REF are short, structured values. They can be format-preserved (`FpeSession.protect("AMOUNT", ...)`).
* SOURCE_CODE and CONTRACT_CLAUSE are whole blocks. They are replaced by a short typed token and restored byte for byte.

Every pattern uses bounded quantifiers on literal alternatives, so no input can make a match backtrack without limit. Ordinary one-line
chat (times, dates, years, room names, plain sentences) never matches: a block needs a multi-line code run, two different code signals,
or two different contract signals close together.
"""
from __future__ import annotations

import re

BLOCK_KINDS = frozenset({"SOURCE_CODE", "CONTRACT_CLAUSE"})
FPE_ONLY_KINDS = frozenset({"AMOUNT", "REF"})  # always counted by audit; rewritten only with --redaction-mode fpe
ENTERPRISE_KINDS =("SOURCE_CODE", "CONTRACT_CLAUSE", "AMOUNT", "REF")
MIN_BLOCK_SEGMENT = 24
_LINE_LIMIT = 2000
_FILLER_GAP = 2
_CLUSTER_GAP = 600
_PARAGRAPH_REACH = 3000

# ------------------------------------------------------------------ AMOUNT
_NUM = r"(?:\d{1,3}(?:[.,]\d{3}){1,6}(?:[.,]\d{1,2})?|\d{3,12}(?:[.,]\d{1,2})?)"
_CODE = r"(?:TL|TRY|USD|EUR|GBP)"
_RE_AMOUNT = re.compile(
    rf"(?<![\w.,])[₺$€£]\s?{_NUM}(?!\d|[.,]\d)"
    rf"|(?<![A-Za-z0-9.,]){_CODE}\s?{_NUM}(?!\d|[.,]\d)"
    rf"|(?<![\d.,]){_NUM}\s?(?:{_CODE}(?![A-Za-z])|[₺$€£])"
)

# --------------------------------------------------------------------- REF
_RE_REF = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2,5}[-/]?(?:19|20)\d{2}[-/]?\d{3,12}(?![A-Za-z0-9])")

# ------------------------------------------------------------- SOURCE_CODE
_SQL_UPPER = re.compile(
    r"\b(?:SELECT\s.{1,120}?\sFROM\s+\w+|INSERT\s+INTO\s+\w+|UPDATE\s+\w+\s+SET\s+\w+|DELETE\s+FROM\s+\w+"
    r"|CREATE\s+TABLE\s+\w+|ALTER\s+TABLE\s+\w+|DROP\s+TABLE\s+\w+)"
)
_SQL_LOWER = re.compile(r"\bselect\s+(?:\*|[\w.]+(?:\s*,\s*[\w.]+)*)\s+from\s+\w+", re.IGNORECASE)
_SECRET_KEY = r"[\w-]{0,30}(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)"
_SIGNALS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(.{0,200}\)\s*(?:->.{0,60})?:"), 2),
    (re.compile(r"^\s*class\s+\w+.{0,120}[:{]\s*$"), 2),
    (re.compile(r"^\s*(?:import\s+[\w.]+(?:\s+as\s+\w+)?|from\s+[\w.]+\s+import\s+[\w*, ]+)\s*;?\s*$"), 1),
    (re.compile(r"\bfunction\s*\w*\s*\(|=>\s*[{(]|\b(?:const|let|var)\s+\w+\s*="), 1),
    (re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\], ]{1,60}\s+\w+\s*\(.{0,160}[;{]\s*$"), 2),
    (re.compile(r"^\s*#include\s*[<\"]"), 2),
    (re.compile(r"^[^;\n]{3,200}[=(][^;\n]{0,200};\s*$"), 1),
    (re.compile(r"^\s*(?:if|for|while|switch)\s*\(.{0,160}\)\s*\{?\s*$"), 1),
    (re.compile(r"^\s*(?:elif|else|try|except|finally)\b.{0,100}:\s*$"), 1),
    (_SQL_UPPER, 2),
    (_SQL_LOWER, 1),
    (re.compile(r"^(?:RUN\s+\S.{0,200}|COPY\s+\S+\s+\S+|ENV\s+\w+[= ]\S+|ENTRYPOINT\s+\[.{0,200}|CMD\s+\[.{0,200}"
                r"|EXPOSE\s+\d+|WORKDIR\s+\S+|ARG\s+\w+)\s*$"), 2),
    (re.compile(r"^FROM\s+[\w./-]+(?::[\w.-]+|@sha256:\w+)?(?:\s+AS\s+\w+)?\s*$"), 1),
    (re.compile(rf"^\s*{_SECRET_KEY}\s*[:=]\s*\S{{4,}}", re.IGNORECASE), 2),
)
_FILLER = re.compile(r"^(?:\s{2,}\S.*|\t.*|\s*[\]\)\}]+[;,]?\s*|\s*)$")


def _line_score(line: str) -> int:
    clipped = line[:_LINE_LIMIT]
    return sum(weight for pattern, weight in _SIGNALS if pattern.search(clipped))


def _fenced_blocks(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    cursor = 0
    while True:
        opening = text.find("```", cursor)
        if opening < 0:
            return spans
        closing = text.find("```", opening + 3)
        end = len(text) if closing < 0 else closing + 3
        if text.count("\n", opening, end) >= 3:
            spans.append((opening, end))
        if closing < 0:
            return spans
        cursor = end


def _line_blocks(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    offset = 0
    first = last = -1
    hits = best = gap = 0

    def close() -> None:
        if first >= 0 and (hits >= 2 or best >= 2):
            spans.append((first, last))

    for line in text.split("\n"):
        end = offset + len(line.rstrip("\r"))
        score = _line_score(line)
        if score:
            if first < 0:
                first = offset
                hits = best = 0
            last, gap = end, 0
            hits, best = hits + 1, max(best, score)
        elif first >= 0:
            if not _FILLER.match(line):
                close()
                first, hits, best, gap = -1, 0, 0, 0
            elif line.strip():  # an indented body line or a lone closing brace belongs to the block above it
                last, gap = end, 0
            else:
                gap += 1
                if gap > _FILLER_GAP:
                    close()
                    first, hits, best, gap = -1, 0, 0, 0
        offset += len(line) + 1
    close()
    return spans


def find_source_code(text: str) -> list[tuple[int, int]]:
    if len(text) < 12:
        return []
    return sorted(set(_fenced_blocks(text)) | set(_line_blocks(text)))


# -------------------------------------------------------- CONTRACT_CLAUSE
_TR_FOLD = str.maketrans({"İ": "i", "I": "i", "ı": "i", "Ç": "c", "ç": "c", "Ğ": "g", "ğ": "g",
                          "Ö": "o", "ö": "o", "Ş": "s", "ş": "s", "Ü": "u", "ü": "u"})
_CONTRACT_GROUPS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gizlilik sozlesmesi|gizlilik anlasmasi|\bnda\b|non-?disclosure|confidentiality agreement|\bgizli bilgi"),
    re.compile(r"\btaraflar\b|\btaraf\s{1,3}[12]\b|\baciklayan taraf|\balici taraf|disclosing party|receiving party"
               r"|\bthe parties\b|\bhereinafter\b"),
    re.compile(r"\bmadde\s{1,3}\d{1,3}\b"),
    re.compile(r"cezai sart|ceza-i sart|liquidated damages|penalty clause|\btazminat"),
    re.compile(r"vergi dairesi|vergi (?:no|numarasi|kimlik)|\btax id\b|\btax number\b"),
    re.compile(r"ticaret sicil|\bsicil no|\bmersis|trade registry"),
    re.compile(r"\bbu sozlesme|\bisbu sozlesme|\bthis agreement|sozlesmenin (?:konusu|suresi|bedeli|feshi)"
               r"|governing law|yetkili mahkeme|\bjurisdiction"),
)


def _paragraph_start(text: str, pos: int) -> int:
    cut = text.rfind("\n\n", 0, pos)
    return max(0 if cut < 0 else cut + 2, pos - _PARAGRAPH_REACH)


def _paragraph_end(text: str, pos: int) -> int:
    cut = text.find("\n\n", pos)
    return min(len(text) if cut < 0 else cut, pos + _PARAGRAPH_REACH)


def find_contract_clauses(text: str) -> list[tuple[int, int]]:
    if len(text) < 20:
        return []
    folded = text.translate(_TR_FOLD).lower()
    if len(folded) != len(text):
        return []
    marks: list[tuple[int, int, int]] = []
    for group, pattern in enumerate(_CONTRACT_GROUPS):
        marks.extend((m.start(), m.end(), group) for m in pattern.finditer(folded))
    marks.sort()
    spans: list[tuple[int, int]] = []
    cluster: list[tuple[int, int, int]] = []

    def flush() -> None:
        if len({g for _, _, g in cluster}) >= 2:
            start = _paragraph_start(text, cluster[0][0])
            end = _paragraph_end(text, max(e for _, e, _ in cluster))
            if spans and start <= spans[-1][1]:
                spans[-1] = (spans[-1][0], max(spans[-1][1], end))
            else:
                spans.append((start, end))

    for mark in marks:
        if cluster and mark[0] - max(e for _, e, _ in cluster) > _CLUSTER_GAP:
            flush()
            cluster = []
        cluster.append(mark)
    if cluster:
        flush()
    return spans


def find_amounts(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _RE_AMOUNT.finditer(text)]


def find_references(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _RE_REF.finditer(text)]
