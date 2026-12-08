"""A small, dependency-free parser for the HCL2 subset used by Terraform.

It is intentionally not a complete HCL2 implementation. It parses the constructs
that matter for static configuration analysis:

    block_type "label" "label" {
      attr = "value"
      nested { ... }
    }

Literals (string, number, bool, null, list, object) are decoded. Anything else
(function calls, references, operators) is preserved as an ``Expr`` carrying the
original text so rules and the dependency graph can inspect it verbatim.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, List


class HclError(Exception):
    """Raised when the token stream cannot be parsed."""

    def __init__(self, message: str, line: int) -> None:
        super().__init__(f"line {line}: {message}")
        self.message = message
        self.line = line


class Expr(str):
    """A non-literal expression kept as raw source text.

    Subclasses ``str`` so consumers can treat it transparently as text.
    """

    @property
    def text(self) -> str:
        return str(self)


@dataclass
class Attribute:
    name: str
    value: Any
    line: int
    raw: str = ""


@dataclass
class Block:
    type: str
    labels: List[str]
    body: "Body"
    line: int
    raw: str = ""

    @property
    def address(self) -> str:
        """Terraform-style address, e.g. ``aws_s3_bucket.logs``."""
        if self.labels:
            return f"{self.type}.{'.'.join(self.labels)}"
        return self.type


@dataclass
class Body:
    attributes: dict = field(default_factory=dict)
    blocks: List[Block] = field(default_factory=list)

    def get(self, name: str, default: Any = None) -> Any:
        attr = self.attributes.get(name)
        return default if attr is None else attr.value

    def blocks_of(self, block_type: str) -> List[Block]:
        return [b for b in self.blocks if b.type == block_type]


@dataclass
class Token:
    kind: str  # IDENT STRING NUMBER PUNCT NEWLINE HEREDOC EOF
    value: Any
    line: int
    start: int
    end: int


_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_HEREDOC_RE = re.compile(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)")


def tokenize(source: str) -> List[Token]:
    tokens: List[Token] = []
    i, line, n = 0, 1, len(source)

    while i < n:
        ch = source[i]

        if ch == "\n":
            tokens.append(Token("NEWLINE", "\n", line, i, i + 1))
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue

        # Comments: #, //, /* ... */
        if ch == "#" or source.startswith("//", i):
            while i < n and source[i] != "\n":
                i += 1
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end == -1:
                raise HclError("unterminated block comment", line)
            line += source.count("\n", i, end)
            i = end + 2
            continue

        # Strings with escapes, interpolation and multi-line support.
        if ch == '"':
            start, start_line = i, line
            i += 1
            buf = []
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    esc = source[i + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(esc, "\\" + esc))
                    i += 2
                    continue
                if ch == c:
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            else:
                raise HclError("unterminated string", start_line)
            text = "".join(buf)
            value = Expr(text) if "${" in text or "%{" in text else text
            tokens.append(Token("STRING", value, start_line, start, i))
            continue

        # Heredocs: <<EOF ... EOF
        m = _HEREDOC_RE.match(source, i)
        if m:
            start, start_line = i, line
            tag = m.group(1)
            i = m.end()
            while i < n and source[i] != "\n":
                i += 1
            i += 1  # consume newline
            body_start = i
            terminator = re.compile(rf"^[ \t]*{re.escape(tag)}[ \t]*$", re.MULTILINE)
            tm = terminator.search(source, i)
            if not tm:
                raise HclError(f"unterminated heredoc {tag}", start_line)
            text = source[body_start : tm.start()]
            line += source.count("\n", start, tm.end())
            i = tm.end()
            tokens.append(Token("STRING", text, start_line, start, i))
            continue

        # Numbers
        m = _NUMBER_RE.match(source, i)
        if m and (ch.isdigit() or (ch == "-" and i + 1 < n and source[i + 1].isdigit())):
            text = m.group(0)
            value = float(text) if ("." in text or "e" in text.lower()) else int(text)
            tokens.append(Token("NUMBER", value, line, i, m.end()))
            i = m.end()
            continue

        # Identifiers / keywords
        m = _IDENT_RE.match(source, i)
        if m:
            tokens.append(Token("IDENT", m.group(0), line, i, m.end()))
            i = m.end()
            continue

        if ch in "{}[]=(),.:?*+-/%!<>":
            tokens.append(Token("PUNCT", ch, line, i, i + 1))
            i += 1
            continue

        raise HclError(f"unexpected character {ch!r}", line)

    tokens.append(Token("EOF", None, line, n, n))
    return tokens


class _Parser:
    def __init__(self, tokens: List[Token], source: str, filename: str) -> None:
        self.tokens = tokens
        self.source = source
        self.filename = filename
        self.pos = 0

    # -- token helpers -------------------------------------------------
    def peek(self, skip_newlines: bool = True) -> Token:
        idx = self.pos
        while skip_newlines and self.tokens[idx].kind == "NEWLINE":
            idx += 1
        return self.tokens[idx]

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def skip_newlines(self) -> None:
        while self.tokens[self.pos].kind == "NEWLINE":
            self.pos += 1

    def expect_punct(self, value: str) -> Token:
        tok = self.peek()
        if tok.kind != "PUNCT" or tok.value != value:
            raise HclError(f"expected {value!r}", tok.line)
        return self.advance()

    # -- grammar -------------------------------------------------------
    def parse_body(self, closing: bool = False) -> Body:
        body = Body()
        while True:
            self.skip_newlines()
            tok = self.peek(skip_newlines=False)
            if tok.kind == "EOF":
                if closing:
                    raise HclError("unexpected end of file, expected '}'", tok.line)
                return body
            if tok.kind == "PUNCT" and tok.value == "}":
                self.advance()
                return body
            if tok.kind != "IDENT":
                raise HclError(f"expected attribute or block, got {tok.value!r}", tok.line)

            name_tok = self.advance()
            nxt = self.peek()
            if nxt.kind == "PUNCT" and nxt.value == "=":
                self.advance()
                attr = self.parse_attribute(name_tok)
                body.attributes[attr.name] = attr
                continue

            labels: List[str] = []
            while True:
                nxt = self.peek()
                if nxt.kind == "STRING":
                    labels.append(str(self.advance().value))
                elif nxt.kind == "IDENT":
                    labels.append(str(self.advance().value))
                elif nxt.kind == "PUNCT" and nxt.value == "{":
                    break
                else:
                    raise HclError("expected block label or '{'", nxt.line)
            open_tok = self.expect_punct("{")
            raw_start = open_tok.end
            inner = self.parse_body(closing=True)
            raw_end = self.tokens[self.pos - 1].start
            body.blocks.append(
                Block(
                    type=name_tok.value,
                    labels=labels,
                    body=inner,
                    line=name_tok.line,
                    raw=self.source[raw_start:raw_end],
                )
            )

    def parse_attribute(self, name_tok: Token) -> Attribute:
        start = self.tokens[self.pos].start
        value = self.parse_value()
        end = self.tokens[self.pos - 1].end
        return Attribute(
            name=name_tok.value,
            value=value,
            line=name_tok.line,
            raw=self.source[start:end],
        )

    def parse_value(self) -> Any:
        tok = self.peek()
        if tok.kind == "STRING":
            return self.advance().value
        if tok.kind == "NUMBER":
            return self.advance().value
        if tok.kind == "PUNCT" and tok.value == "[":
            return self.parse_list()
        if tok.kind == "PUNCT" and tok.value == "{":
            return self.parse_object()
        if tok.kind == "IDENT":
            if tok.value in ("true", "false"):
                self.advance()
                return tok.value == "true"
            if tok.value == "null":
                self.advance()
                return None
        return self.parse_expr()

    def parse_list(self) -> List[Any]:
        self.expect_punct("[")
        items: List[Any] = []
        while True:
            self.skip_newlines()
            tok = self.peek(skip_newlines=False)
            if tok.kind == "PUNCT" and tok.value == "]":
                self.advance()
                return items
            if tok.kind == "EOF":
                raise HclError("unterminated list", tok.line)
            items.append(self.parse_value())
            self.skip_newlines()
            tok = self.peek(skip_newlines=False)
            if tok.kind == "PUNCT" and tok.value == ",":
                self.advance()
            elif tok.kind == "PUNCT" and tok.value == "]":
                continue
            else:
                raise HclError("expected ',' or ']' in list", tok.line)

    def parse_object(self) -> dict:
        self.expect_punct("{")
        result: dict = {}
        while True:
            self.skip_newlines()
            tok = self.peek(skip_newlines=False)
            if tok.kind == "PUNCT" and tok.value == "}":
                self.advance()
                return result
            if tok.kind == "EOF":
                raise HclError("unterminated object", tok.line)
            key_tok = self.advance()
            if key_tok.kind not in ("IDENT", "STRING", "NUMBER"):
                raise HclError("invalid object key", key_tok.line)
            key = str(key_tok.value)
            sep = self.peek()
            if sep.kind == "PUNCT" and sep.value in ("=", ":"):
                self.advance()
            else:
                raise HclError("expected '=' or ':' in object", sep.line)
            result[key] = self.parse_value()
            self.skip_newlines()
            tok = self.peek(skip_newlines=False)
            if tok.kind == "PUNCT" and tok.value == ",":
                self.advance()

    def parse_expr(self) -> Expr:
        """Consume a raw expression up to a newline/comma/closing bracket."""
        start_tok = self.peek()
        start = start_tok.start
        depth = 0
        last_end = start
        while True:
            tok = self.tokens[self.pos]
            if tok.kind == "EOF":
                break
            if depth == 0 and tok.kind == "NEWLINE":
                break
            if depth == 0 and tok.kind == "PUNCT" and tok.value in (",", "]", "}"):
                break
            if tok.kind == "PUNCT" and tok.value in "([{":
                depth += 1
            elif tok.kind == "PUNCT" and tok.value in ")]}":
                depth -= 1
            last_end = tok.end
            self.pos += 1
        text = self.source[start:last_end].strip()
        return Expr(text)


def parse(source: str, filename: str = "<string>") -> Body:
    """Parse an HCL document into a :class:`Body`."""
    return _Parser(tokenize(source), source, filename).parse_body()


REFERENCE_RE = re.compile(r"\b([a-z][a-z0-9_]*)\.([A-Za-z0-9_\-]+)(?:\.[A-Za-z0-9_\-\[\]\"']+)*")
INTERPOLATION_RE = re.compile(r"\$\{([^}]*)\}")
META_SCOPES = {"var", "local", "module", "data", "path", "each", "count", "self", "terraform"}


def mask_strings(raw: str) -> str:
    """Blank out string literals and comments, keeping ``${...}`` expressions.

    Attribute values such as ``instance_type = "m5.24xlarge"`` look exactly like
    HCL references, so they must not be scanned as such. Only interpolations
    inside a string can contain real references.
    """
    out: List[str] = []
    i, n = 0, len(raw or "")
    while i < n:
        ch = raw[i]
        if ch == '"':
            j = i + 1
            inner: List[str] = []
            while j < n:
                if raw[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if raw[j] == '"':
                    break
                inner.append(raw[j])
                j += 1
            for match in INTERPOLATION_RE.finditer("".join(inner)):
                out.append(" " + match.group(1) + " ")
            out.append(" ")
            i = j + 1
            continue
        if ch == "#" or raw.startswith("//", i):
            newline = raw.find("\n", i)
            i = n if newline == -1 else newline
            continue
        if raw.startswith("/*", i):
            end = raw.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_references(raw: str) -> set:
    """Return ``type.name`` resource addresses referenced by an HCL fragment."""
    refs = set()
    for match in REFERENCE_RE.finditer(mask_strings(raw)):
        owner, name = match.group(1), match.group(2)
        if owner in META_SCOPES:
            continue
        # Real Terraform resource types are namespaced (``aws_s3_bucket``,
        # ``google_storage_bucket``, ``random_id``); digits-and-dots values are not.
        if "_" not in owner:
            continue
        refs.add(f"{owner}.{name}")
    return refs
