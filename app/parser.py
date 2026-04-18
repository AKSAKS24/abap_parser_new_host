from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Pattern, Tuple, Iterable


@dataclass
class SpanSpec:
    block_type: str
    start_re: Pattern[str]
    end_re: Optional[Pattern[str]] = None
    capture_name_group: Optional[int] = 1
    container: bool = False


@dataclass
class Span:
    block_type: str
    name: str
    start_line: int
    end_line: int
    children: List["Span"] = field(default_factory=list)

    @property
    def is_container(self) -> bool:
        return bool(self.children)


class ABAPParser:
    """
    Robust structural ABAP parser.

    Goals:
    - Accept raw ABAP code with any mix of upper/lower case.
    - Ignore comments and string literals for structural detection.
    - Preserve original source exactly in returned blocks.
    - Return raw_code_* segments for any text/comments between detected blocks.
    - Work for program/class/include/function-group style sources.
    """

    _DECLARATION_SPECS: Tuple[SpanSpec, ...] = (
        SpanSpec(
            block_type="report",
            start_re=re.compile(r"^\s*report\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=None,
        ),
        SpanSpec(
            block_type="program",
            start_re=re.compile(r"^\s*program\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=None,
        ),
        SpanSpec(
            block_type="function_pool",
            start_re=re.compile(r"^\s*function-pool\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=None,
        ),
        SpanSpec(
            block_type="type_pool",
            start_re=re.compile(r"^\s*type-pool\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=None,
        ),
        SpanSpec(
            block_type="interface_pool",
            start_re=re.compile(r"^\s*interface-pool\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=None,
        ),
    )

    _EXPLICIT_BLOCK_SPECS: Tuple[SpanSpec, ...] = (
        SpanSpec(
            block_type="class_definition",
            start_re=re.compile(r"^\s*class\s+([\w/]+)\s+definition\b", re.IGNORECASE),
            end_re=re.compile(r"^\s*endclass\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="class_implementation",
            start_re=re.compile(r"^\s*class\s+([\w/]+)\s+implementation\s*\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endclass\s*\.\s*$", re.IGNORECASE),
            container=True,
        ),
        SpanSpec(
            block_type="interface",
            start_re=re.compile(r"^\s*interface\s+([\w/]+)\b", re.IGNORECASE),
            end_re=re.compile(r"^\s*endinterface\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="method",
            start_re=re.compile(r"^\s*method\s+([\w/]+)\s*\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endmethod\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="form",
            start_re=re.compile(r"^\s*form\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endform\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="function",
            start_re=re.compile(r"^\s*function\s+([\w/]+)\s*\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endfunction\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="module",
            start_re=re.compile(r"^\s*module\s+([\w/]+)(?:\s+input|\s+output)?\s*\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endmodule\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="macro",
            start_re=re.compile(r"^\s*define\s+([\w/]+)\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*end-of-definition\s*\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="selection_block",
            start_re=re.compile(r"^\s*selection-screen\s+begin\s+of\s+block\s+([\w/]+)\b.*?\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*selection-screen\s+end\s+of\s+block\b.*?\.\s*$", re.IGNORECASE),
            container=False,
        ),
        SpanSpec(
            block_type="try",
            start_re=re.compile(r"^\s*try\s*\.\s*$", re.IGNORECASE),
            end_re=re.compile(r"^\s*endtry\s*\.\s*$", re.IGNORECASE),
            capture_name_group=None,
            container=False,
        ),
    )

    _EVENT_PATTERNS: Tuple[Tuple[str, Pattern[str]], ...] = (
        ("event", re.compile(r"^\s*initialization\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*load-of-program\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*start-of-selection\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*end-of-selection\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*top-of-page\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*end-of-page\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*at\s+line-selection\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*at\s+user-command\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*at\s+pf\d+\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*get\s+([\w/]+)\s*\.\s*$", re.IGNORECASE)),
        ("event", re.compile(r"^\s*at\s+selection-screen\b.*?\.\s*$", re.IGNORECASE)),
    )

    _CONTAINER_TYPES = {"class_implementation"}

    def parse(self, pgm_name: str, inc_name: str, code: str) -> List[dict]:
        normalized = self._normalize_code(code)
        original_lines = normalized.split("\n")
        cleaned_lines = [self._clean_for_scan(line) for line in original_lines]

        explicit_tree = self._build_explicit_tree(cleaned_lines)
        blocks = self._flatten_region(
            pgm_name=pgm_name,
            inc_name=inc_name,
            original_lines=original_lines,
            cleaned_lines=cleaned_lines,
            region_start=1,
            region_end=len(original_lines),
            spans=explicit_tree,
        )
        return blocks

    def _normalize_code(self, code: str) -> str:
        return code.replace("\r\n", "\n").replace("\r", "\n")

    def _clean_for_scan(self, line: str) -> str:
        """
        Create a scan-safe line for structure detection.

        Rules:
        - Full-line comments become blank.
        - Inline comments beginning with " are removed unless inside string literal.
        - Single quoted literals and backtick literals are blanked to preserve layout.
        - Case is normalized to lowercase.
        """
        if not line:
            return ""

        stripped = line.lstrip()
        if stripped.startswith("*"):
            return ""

        out: List[str] = []
        i = 0
        n = len(line)
        in_single = False
        in_backtick = False

        while i < n:
            ch = line[i]

            if ch == "'" and not in_backtick:
                out.append(" ")
                i += 1
                while i < n:
                    if line[i] == "'":
                        out.append(" ")
                        # escaped single quote inside ABAP literal: ''
                        if i + 1 < n and line[i + 1] == "'":
                            out.append(" ")
                            i += 2
                            continue
                        i += 1
                        break
                    out.append(" ")
                    i += 1
                in_single = False
                continue

            if ch == "`" and not in_single:
                out.append(" ")
                i += 1
                while i < n:
                    if line[i] == "`":
                        out.append(" ")
                        i += 1
                        break
                    out.append(" ")
                    i += 1
                in_backtick = False
                continue

            if ch == '"':
                break

            out.append(ch.lower())
            i += 1

        return "".join(out).rstrip()

    def _build_explicit_tree(self, cleaned_lines: List[str]) -> List[Span]:
        root_spans: List[Span] = []
        stack: List[Tuple[SpanSpec, Span]] = []

        for idx, line in enumerate(cleaned_lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            # Close on matching explicit end.
            if stack:
                top_spec, top_span = stack[-1]
                if top_spec.end_re is not None and top_spec.end_re.match(stripped):
                    top_span.end_line = idx
                    stack.pop()
                    continue

            # Open new explicit block if any pattern matches.
            matched_spec = None
            match_obj = None
            for spec in self._EXPLICIT_BLOCK_SPECS:
                m = spec.start_re.match(stripped)
                if m:
                    matched_spec = spec
                    match_obj = m
                    break

            if matched_spec is None:
                continue

            name = ""
            if matched_spec.capture_name_group is not None and match_obj is not None:
                try:
                    name = match_obj.group(matched_spec.capture_name_group) or ""
                except IndexError:
                    name = ""

            span = Span(
                block_type=matched_spec.block_type,
                name=name,
                start_line=idx,
                end_line=idx,
            )

            if stack:
                stack[-1][1].children.append(span)
            else:
                root_spans.append(span)

            if matched_spec.end_re is None:
                continue
            stack.append((matched_spec, span))

        # Close any unterminated blocks at EOF.
        eof = len(cleaned_lines)
        while stack:
            _, span = stack.pop()
            span.end_line = eof

        return self._sort_tree(root_spans)

    def _sort_tree(self, spans: List[Span]) -> List[Span]:
        ordered = sorted(spans, key=lambda s: (s.start_line, s.end_line))
        for span in ordered:
            span.children = self._sort_tree(span.children)
        return ordered

    def _flatten_region(
        self,
        pgm_name: str,
        inc_name: str,
        original_lines: List[str],
        cleaned_lines: List[str],
        region_start: int,
        region_end: int,
        spans: List[Span],
        raw_seq: Optional[List[int]] = None,
    ) -> List[dict]:
        if raw_seq is None:
            raw_seq = [1]

        results: List[dict] = []
        cursor = region_start

        for span in spans:
            if span.start_line > region_end or span.end_line < region_start:
                continue

            if cursor < span.start_line:
                results.extend(
                    self._emit_gap_region(
                        pgm_name,
                        inc_name,
                        original_lines,
                        cleaned_lines,
                        cursor,
                        span.start_line - 1,
                        raw_seq,
                    )
                )

            if span.block_type in self._CONTAINER_TYPES:
                results.extend(
                    self._flatten_container(
                        pgm_name,
                        inc_name,
                        original_lines,
                        cleaned_lines,
                        span,
                        raw_seq,
                    )
                )
            else:
                results.append(
                    self._make_block(
                        pgm_name=pgm_name,
                        inc_name=inc_name,
                        block_type=span.block_type,
                        name=span.name,
                        start_line=span.start_line,
                        end_line=span.end_line,
                        code=self._slice_code(original_lines, span.start_line, span.end_line),
                    )
                )

            cursor = max(cursor, span.end_line + 1)

        if cursor <= region_end:
            results.extend(
                self._emit_gap_region(
                    pgm_name,
                    inc_name,
                    original_lines,
                    cleaned_lines,
                    cursor,
                    region_end,
                    raw_seq,
                )
            )

        return results

    def _flatten_container(
        self,
        pgm_name: str,
        inc_name: str,
        original_lines: List[str],
        cleaned_lines: List[str],
        span: Span,
        raw_seq: List[int],
    ) -> List[dict]:
        # For class implementation, emit raw_code_* around method blocks,
        # and emit each method as its own block.
        return self._flatten_region(
            pgm_name=pgm_name,
            inc_name=inc_name,
            original_lines=original_lines,
            cleaned_lines=cleaned_lines,
            region_start=span.start_line,
            region_end=span.end_line,
            spans=span.children,
            raw_seq=raw_seq,
        )

    def _emit_gap_region(
        self,
        pgm_name: str,
        inc_name: str,
        original_lines: List[str],
        cleaned_lines: List[str],
        start_line: int,
        end_line: int,
        raw_seq: List[int],
    ) -> List[dict]:
        if start_line > end_line:
            return []

        # First split gap into declaration statements / event sections / raw_code.
        results: List[dict] = []
        cursor = start_line
        markers = self._find_implicit_markers(cleaned_lines, start_line, end_line)

        for block_type, name, marker_start, marker_end in markers:
            if cursor < marker_start:
                results.extend(
                    self._emit_raw_if_not_empty(
                        pgm_name,
                        inc_name,
                        original_lines,
                        cursor,
                        marker_start - 1,
                        raw_seq,
                    )
                )

            results.append(
                self._make_block(
                    pgm_name=pgm_name,
                    inc_name=inc_name,
                    block_type=block_type,
                    name=name,
                    start_line=marker_start,
                    end_line=marker_end,
                    code=self._slice_code(original_lines, marker_start, marker_end),
                )
            )
            cursor = marker_end + 1

        if cursor <= end_line:
            results.extend(
                self._emit_raw_if_not_empty(
                    pgm_name,
                    inc_name,
                    original_lines,
                    cursor,
                    end_line,
                    raw_seq,
                )
            )

        return results

    def _find_implicit_markers(
        self,
        cleaned_lines: List[str],
        start_line: int,
        end_line: int,
    ) -> List[Tuple[str, str, int, int]]:
        single_line_markers: List[Tuple[str, str, int, int]] = []
        event_starts: List[Tuple[str, str, int]] = []

        for line_no in range(start_line, end_line + 1):
            stripped = cleaned_lines[line_no - 1].strip()
            if not stripped:
                continue

            matched_decl = False
            for spec in self._DECLARATION_SPECS:
                m = spec.start_re.match(stripped)
                if m:
                    name = m.group(spec.capture_name_group or 1) if spec.capture_name_group else ""
                    single_line_markers.append((spec.block_type, name or "", line_no, line_no))
                    matched_decl = True
                    break
            if matched_decl:
                continue

            for block_type, pat in self._EVENT_PATTERNS:
                m = pat.match(stripped)
                if m:
                    name = stripped.rstrip(".").strip()
                    if m.groups():
                        first_group = next((g for g in m.groups() if g), None)
                        if first_group:
                            name = f"{name} [{first_group}]"
                    event_starts.append((block_type, name, line_no))
                    break

        event_markers: List[Tuple[str, str, int, int]] = []
        for idx, (block_type, name, marker_start) in enumerate(event_starts):
            next_start = event_starts[idx + 1][2] if idx + 1 < len(event_starts) else end_line + 1
            event_markers.append((block_type, name, marker_start, next_start - 1))

        all_markers = single_line_markers + event_markers
        all_markers.sort(key=lambda x: (x[2], x[3]))
        return all_markers

    def _emit_raw_if_not_empty(
        self,
        pgm_name: str,
        inc_name: str,
        original_lines: List[str],
        start_line: int,
        end_line: int,
        raw_seq: List[int],
    ) -> List[dict]:
        if start_line > end_line:
            return []

        code = self._slice_code(original_lines, start_line, end_line)
        if not code.strip():
            return []

        block = self._make_block(
            pgm_name=pgm_name,
            inc_name=inc_name,
            block_type=f"raw_code_{raw_seq[0]}",
            name="",
            start_line=start_line,
            end_line=end_line,
            code=code,
        )
        raw_seq[0] += 1
        return [block]

    def _slice_code(self, original_lines: List[str], start_line: int, end_line: int) -> str:
        return "\n".join(original_lines[start_line - 1 : end_line])

    def _make_block(
        self,
        pgm_name: str,
        inc_name: str,
        block_type: str,
        name: str,
        start_line: int,
        end_line: int,
        code: str,
    ) -> dict:
        return {
            "pgm_name": pgm_name,
            "inc_name": inc_name,
            "type": block_type,
            "name": name,
            "start_line": start_line,
            "end_line": end_line,
            "code": code,
        }
