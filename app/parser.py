from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any, Tuple
import re


@dataclass
class Statement:
    text: str
    start_line: int
    end_line: int


@dataclass
class BlockNode:
    block_type: str
    name: str
    start_line: int
    end_line: Optional[int] = None
    container: bool = False
    children: List["BlockNode"] = field(default_factory=list)


class ABAPBlockParser:
    """
    ABAP source parser with stable, non-overlapping output.

    Design:
    - Scan on cleaned code, extract from original code
    - Full-line comments (*) do not affect detection
    - Inline comments (") do not affect detection
    - Comments inside a detected block remain inside returned code
    - Content between detected blocks becomes raw_code_*
    - Container nodes are used internally for parsing, not emitted as overlapping rows
    """

    SIMPLE_HEADER_PATTERNS = [
        ("report", re.compile(r"^report\s+(.+?)\.$", re.IGNORECASE)),
        ("program", re.compile(r"^program\s+(.+?)\.$", re.IGNORECASE)),
        ("include", re.compile(r"^include\s+(.+?)\.$", re.IGNORECASE)),
        ("function_pool", re.compile(r"^function-pool\s+(.+?)\.$", re.IGNORECASE)),
        ("type_pool", re.compile(r"^type-pool[s]?\s+(.+?)\.$", re.IGNORECASE)),
        ("interface_pool", re.compile(r"^interface-pool\s+(.+?)\.$", re.IGNORECASE)),
        ("class_pool", re.compile(r"^class-pool\s+(.+?)\.$", re.IGNORECASE)),
        ("class_definition_deferred", re.compile(r"^class\s+(.+?)\s+definition\s+(?:deferred|load)\.$", re.IGNORECASE)),
        ("interface_definition_deferred", re.compile(r"^interface\s+(.+?)\s+deferred\.$", re.IGNORECASE)),
    ]

    EVENT_PATTERNS = [
        re.compile(r"^initialization\.$", re.IGNORECASE),
        re.compile(r"^load-of-program\.$", re.IGNORECASE),
        re.compile(r"^start-of-selection\.$", re.IGNORECASE),
        re.compile(r"^end-of-selection\.$", re.IGNORECASE),
        re.compile(r"^top-of-page(?:\s+.*)?\.$", re.IGNORECASE),
        re.compile(r"^end-of-page\.$", re.IGNORECASE),
        re.compile(r"^top-of-page during line-selection\.$", re.IGNORECASE),
        re.compile(r"^at\s+selection-screen(?:\s+.*)?\.$", re.IGNORECASE),
        re.compile(r"^at\s+line-selection\.$", re.IGNORECASE),
        re.compile(r"^at\s+user-command\.$", re.IGNORECASE),
        re.compile(r"^get(?:\s+late)?\s+.+?\.$", re.IGNORECASE),
    ]

    START_PATTERNS_ROOT = [
        ("class_definition", re.compile(r"^class\s+(.+?)\s+definition(?:\s+.*)?\.$", re.IGNORECASE)),
        ("class_implementation", re.compile(r"^class\s+(.+?)\s+implementation\.$", re.IGNORECASE)),
        ("interface_definition", re.compile(r"^interface\s+(.+?)\.$", re.IGNORECASE)),
        ("form", re.compile(r"^form\s+(.+?)\.$", re.IGNORECASE)),
        ("function", re.compile(r"^function\s+(.+?)\.$", re.IGNORECASE)),
        ("module", re.compile(r"^module\s+(.+?)\s+(input|output)\.$", re.IGNORECASE)),
        ("macro", re.compile(r"^define\s+(.+?)\.$", re.IGNORECASE)),
        ("enhancement", re.compile(r"^enhancement\s+(.+?)\.$", re.IGNORECASE)),
        ("enhancement_section", re.compile(r"^enhancement-section\s+(.+?)\.$", re.IGNORECASE)),
        ("implement_section", re.compile(r"^implement(?:ation)?-section\s+(.+?)\.$", re.IGNORECASE)),
        ("test_seam", re.compile(r"^test-seam\s+(.+?)\.$", re.IGNORECASE)),
        ("test_injection", re.compile(r"^test-injection\s+(.+?)\.$", re.IGNORECASE)),
    ]

    START_PATTERNS_CLASS_IMPL = [
        ("method", re.compile(r"^method\s+(.+?)\.$", re.IGNORECASE)),
    ]

    END_PATTERNS = {
        "class_definition": re.compile(r"^endclass\.$", re.IGNORECASE),
        "class_implementation": re.compile(r"^endclass\.$", re.IGNORECASE),
        "interface_definition": re.compile(r"^endinterface\.$", re.IGNORECASE),
        "method": re.compile(r"^endmethod\.$", re.IGNORECASE),
        "form": re.compile(r"^endform\.$", re.IGNORECASE),
        "function": re.compile(r"^endfunction\.$", re.IGNORECASE),
        "module": re.compile(r"^endmodule\.$", re.IGNORECASE),
        "macro": re.compile(r"^end-of-definition\.$", re.IGNORECASE),
        "enhancement": re.compile(r"^endenhancement\.$", re.IGNORECASE),
        "enhancement_section": re.compile(r"^end-enhancement-section\.$", re.IGNORECASE),
        "implement_section": re.compile(r"^end-implementation-section\.$", re.IGNORECASE),
        "test_seam": re.compile(r"^end-test-seam\.$", re.IGNORECASE),
        "test_injection": re.compile(r"^end-test-injection\.$", re.IGNORECASE),
    }

    CONTAINER_TYPES = {"class_implementation"}

    @staticmethod
    def normalize_newlines(code: str) -> str:
        return code.replace("\r\n", "\n").replace("\r", "\n")

    @staticmethod
    def _clean_line_for_scan(line: str) -> str:
        stripped = line.lstrip()
        if stripped.startswith("*"):
            return ""

        result: List[str] = []
        i = 0
        n = len(line)

        while i < n:
            ch = line[i]

            if ch == "'":
                result.append(" ")
                i += 1
                while i < n:
                    if line[i] == "'":
                        result.append(" ")
                        if i + 1 < n and line[i + 1] == "'":
                            result.append(" ")
                            i += 2
                            continue
                        i += 1
                        break
                    result.append(" ")
                    i += 1
                continue

            if ch == "`":
                result.append(" ")
                i += 1
                while i < n:
                    if line[i] == "`":
                        result.append(" ")
                        i += 1
                        break
                    result.append(" ")
                    i += 1
                continue

            if ch == '"':
                break

            result.append(ch)
            i += 1

        return "".join(result)

    def _build_statements(self, code: str) -> Tuple[List[str], List[str], List[Statement]]:
        code = self.normalize_newlines(code)
        original_lines = code.split("\n")
        clean_lines = [self._clean_line_for_scan(line) for line in original_lines]

        statements: List[Statement] = []
        buffer = ""
        stmt_start_line: Optional[int] = None

        for idx, clean_line in enumerate(clean_lines, start=1):
            stripped = clean_line.strip()
            if not stripped:
                continue

            if stmt_start_line is None:
                stmt_start_line = idx

            if buffer:
                buffer += " "
            buffer += stripped

            while "." in buffer:
                before, after = buffer.split(".", 1)
                before = " ".join(before.strip().split())
                if before:
                    statements.append(
                        Statement(
                            text=before + ".",
                            start_line=stmt_start_line,
                            end_line=idx,
                        )
                    )
                buffer = after.strip()
                stmt_start_line = idx if buffer else None

        if buffer.strip():
            statements.append(
                Statement(
                    text=" ".join(buffer.strip().split()),
                    start_line=stmt_start_line or len(original_lines),
                    end_line=len(original_lines),
                )
            )

        return original_lines, clean_lines, statements

    @staticmethod
    def _first_token(value: str) -> str:
        value = value.strip()
        return value.split()[0] if value else ""

    def _extract_name(self, block_type: str, match: re.Match) -> str:
        if block_type == "method":
            return match.group(1).strip()

        if block_type in {
            "class_definition",
            "class_implementation",
            "interface_definition",
            "report",
            "program",
            "include",
            "function_pool",
            "type_pool",
            "interface_pool",
            "class_pool",
            "class_definition_deferred",
            "interface_definition_deferred",
            "enhancement",
            "enhancement_section",
            "implement_section",
            "test_seam",
            "test_injection",
            "function",
        }:
            return self._first_token(match.group(1))

        if block_type in {"form", "module", "macro"}:
            return self._first_token(match.group(1))

        return self._first_token(match.group(1))

    def _match_simple_header(self, stmt_text: str) -> Optional[Tuple[str, str]]:
        for block_type, pattern in self.SIMPLE_HEADER_PATTERNS:
            m = pattern.match(stmt_text)
            if m:
                return block_type, self._extract_name(block_type, m)
        return None

    def _match_event(self, stmt_text: str) -> Optional[str]:
        for pattern in self.EVENT_PATTERNS:
            if pattern.match(stmt_text):
                return stmt_text[:-1].strip() if stmt_text.endswith(".") else stmt_text.strip()
        return None

    def _match_start(self, stmt_text: str, context_type: str) -> Optional[Tuple[str, str]]:
        patterns = self.START_PATTERNS_CLASS_IMPL if context_type == "class_implementation" else self.START_PATTERNS_ROOT

        for block_type, pattern in patterns:
            m = pattern.match(stmt_text)
            if not m:
                continue

            if block_type == "class_definition" and re.search(r"\b(deferred|load)\b", stmt_text, flags=re.IGNORECASE):
                return None

            return block_type, self._extract_name(block_type, m)

        return None

    def _is_root_boundary(self, stmt_text: str) -> bool:
        return (
            self._match_simple_header(stmt_text) is not None
            or self._match_event(stmt_text) is not None
            or self._match_start(stmt_text, "root") is not None
        )

    def _parse_tree(self, code: str) -> Tuple[List[str], BlockNode]:
        original_lines, _clean_lines, statements = self._build_statements(code)

        root = BlockNode(
            block_type="root",
            name="",
            start_line=1,
            end_line=len(original_lines),
            container=True,
        )

        stack: List[BlockNode] = [root]
        current_event: Optional[BlockNode] = None
        last_stmt_end = 0

        for stmt in statements:
            text = stmt.text.strip()

            if current_event and len(stack) == 1 and self._is_root_boundary(text):
                current_event.end_line = max(current_event.start_line, last_stmt_end)
                current_event = None

            if current_event:
                last_stmt_end = stmt.end_line
                continue

            if len(stack) > 1:
                top = stack[-1]
                end_pattern = self.END_PATTERNS.get(top.block_type)
                if end_pattern and end_pattern.match(text):
                    top.end_line = stmt.end_line
                    stack.pop()
                    last_stmt_end = stmt.end_line
                    continue

            context_type = stack[-1].block_type if len(stack) > 1 else "root"

            if len(stack) == 1:
                header = self._match_simple_header(text)
                if header:
                    block_type, name = header
                    root.children.append(
                        BlockNode(
                            block_type=block_type,
                            name=name,
                            start_line=stmt.start_line,
                            end_line=stmt.end_line,
                            container=False,
                        )
                    )
                    last_stmt_end = stmt.end_line
                    continue

                event_name = self._match_event(text)
                if event_name:
                    current_event = BlockNode(
                        block_type="event_block",
                        name=event_name,
                        start_line=stmt.start_line,
                        end_line=None,
                        container=False,
                    )
                    root.children.append(current_event)
                    last_stmt_end = stmt.end_line
                    continue

            start_match = self._match_start(text, context_type)
            if start_match:
                block_type, name = start_match
                node = BlockNode(
                    block_type=block_type,
                    name=name,
                    start_line=stmt.start_line,
                    end_line=None,
                    container=block_type in self.CONTAINER_TYPES,
                )
                stack[-1].children.append(node)
                stack.append(node)
                last_stmt_end = stmt.end_line
                continue

            last_stmt_end = stmt.end_line

        if current_event and current_event.end_line is None:
            current_event.end_line = len(original_lines)

        while len(stack) > 1:
            node = stack.pop()
            if node.end_line is None:
                node.end_line = len(original_lines)

        return original_lines, root

    @staticmethod
    def _extract_code(lines: List[str], start_line: int, end_line: int) -> str:
        return "\n".join(lines[start_line - 1:end_line])

    @staticmethod
    def _range_has_visible_content(lines: List[str], start_line: int, end_line: int) -> bool:
        for line_no in range(start_line, end_line + 1):
            if lines[line_no - 1].strip():
                return True
        return False

    def parse(self, pgm_name: str, inc_name: str, code: str) -> List[Dict[str, Any]]:
        original_lines, root = self._parse_tree(code)
        records: List[Dict[str, Any]] = []
        raw_counter = 1

        def emit(block_type: str, name: str, start_line: int, end_line: int) -> None:
            records.append(
                {
                    "pgm_name": pgm_name,
                    "inc_name": inc_name,
                    "type": block_type,
                    "name": name,
                    "start_line": start_line,
                    "end_line": end_line,
                    "code": self._extract_code(original_lines, start_line, end_line),
                }
            )

        def walk(parent: BlockNode) -> None:
            nonlocal raw_counter

            children = sorted(
                parent.children,
                key=lambda c: (c.start_line, c.end_line if c.end_line is not None else 10**12),
            )

            cursor = parent.start_line

            for child in children:
                child_end = child.end_line or len(original_lines)

                if cursor <= child.start_line - 1:
                    if self._range_has_visible_content(original_lines, cursor, child.start_line - 1):
                        emit(f"raw_code_{raw_counter}", "", cursor, child.start_line - 1)
                        raw_counter += 1

                if child.children and child.block_type in self.CONTAINER_TYPES:
                    walk(child)
                else:
                    emit(child.block_type, child.name, child.start_line, child_end)

                cursor = child_end + 1

            parent_end = parent.end_line or len(original_lines)
            if cursor <= parent_end:
                if self._range_has_visible_content(original_lines, cursor, parent_end):
                    emit(f"raw_code_{raw_counter}", "", cursor, parent_end)
                    raw_counter += 1

        walk(root)
        return records