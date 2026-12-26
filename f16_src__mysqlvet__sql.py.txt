"""A small reader for the GRANT and CREATE USER statements in a .sql file."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class UserSpec:
    user: str
    host: str


@dataclass
class Grant:
    line: int
    privileges: List[str]
    level: str
    users: List[UserSpec] = field(default_factory=list)
    identified_by: Optional[str] = None
    identified_by_hash: bool = False
    with_grant_option: bool = False


@dataclass
class CreateUser:
    line: int
    users: List[UserSpec]
    identified_by: Optional[str] = None
    identified_by_hash: bool = False
    password_missing: bool = False


class SqlError(ValueError):
    """A statement could not be read."""


def _strip_comments(text: str) -> str:
    """Remove -- and /* */ comments while keeping line count intact."""
    out: List[str] = []
    index = 0
    length = len(text)
    in_string = False
    quote = ""
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                in_string = False
            index += 1
            continue
        if char in ("'", '"', "`"):
            in_string = True
            quote = char
            out.append(char)
            index += 1
            continue
        if char == "-" and text.startswith("--", index) and (index + 2 >= length or text[index + 2] in " \t\r\n"):
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "#":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "/" and text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end == -1:
                end = length
            out.append("\n" * text.count("\n", index, end))
            index = end + 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def split_statements(text: str) -> List[Tuple[str, int]]:
    """Split on semicolons outside strings. Returns (statement, start line)."""
    clean = _strip_comments(text)
    statements: List[Tuple[str, int]] = []
    buffer: List[str] = []
    in_string = False
    quote = ""
    start_line = 1
    line = 1
    index = 0
    length = len(clean)
    while index < length:
        char = clean[index]
        if in_string:
            buffer.append(char)
            if char == "\\" and index + 1 < length:
                buffer.append(clean[index + 1])
                if clean[index + 1] == "\n":
                    line += 1
                index += 2
                continue
            if char == quote:
                in_string = False
            if char == "\n":
                line += 1
            index += 1
            continue
        if char in ("'", '"', "`"):
            in_string = True
            quote = char
            if not "".join(buffer).strip():
                start_line = line
            buffer.append(char)
            index += 1
            continue
        if char == ";":
            statement = "".join(buffer).strip()
            if statement:
                statements.append((statement, start_line))
            buffer = []
            index += 1
            continue
        if char == "\n":
            line += 1
        if not "".join(buffer).strip() and not char.isspace():
            start_line = line
        buffer.append(char)
        index += 1
    tail = "".join(buffer).strip()
    if tail:
        statements.append((tail, start_line))
    return statements


TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<str>'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")
  | (?P<ident>`(?:[^`]|``)*`)
  | (?P<word>[A-Za-z_][A-Za-z0-9_$]*)
  | (?P<punct>[(),.*@=])
  | (?P<other>.)
    """,
    re.VERBOSE,
)


@dataclass
class Token:
    kind: str
    value: str


def tokenize(statement: str) -> List[Token]:
    tokens: List[Token] = []
    for match in TOKEN.finditer(statement):
        kind = match.lastgroup or "other"
        if kind == "ws":
            continue
        value = match.group(0)
        if kind == "str":
            quote = value[0]
            value = value[1:-1].replace(quote * 2, quote)
            for escaped, plain in (("\\'", "'"), ('\\"', '"'), ("\\\\", "\\"), ("\\n", "\n"), ("\\r", "\r")):
                value = value.replace(escaped, plain)
        elif kind == "ident":
            value = value[1:-1].replace("``", "`")
            kind = "word"
        tokens.append(Token(kind, value))
    return tokens


def _is_word(token: Optional[Token], *words: str) -> bool:
    return token is not None and token.kind == "word" and token.value.upper() in words


def _read_user(tokens: List[Token], index: int) -> Tuple[Optional[UserSpec], int]:
    """Read 'user'@'host' (or user@host) starting at index."""
    if index >= len(tokens):
        return None, index
    first = tokens[index]
    if first.kind == "str":
        user = first.value
    elif first.kind == "word":
        user = first.value
    else:
        return None, index
    index += 1
    if index < len(tokens) and tokens[index].kind == "punct" and tokens[index].value == "@":
        index += 1
        if index >= len(tokens):
            return None, index
        host_token = tokens[index]
        if host_token.kind == "str":
            host = host_token.value
        elif host_token.kind == "word":
            host = host_token.value
        else:
            return None, index
        index += 1
        return UserSpec(user=user, host=host), index
    return UserSpec(user=user, host="%"), index


def parse_grant(statement: str, line: int) -> Optional[Grant]:
    tokens = tokenize(statement)
    if not tokens or not _is_word(tokens[0], "GRANT"):
        return None
    index = 1
    privileges: List[str] = []
    current: List[str] = []
    while index < len(tokens) and not _is_word(tokens[index], "ON"):
        token = tokens[index]
        if token.kind == "punct" and token.value == ",":
            if current:
                privileges.append(" ".join(current).upper())
                current = []
        else:
            current.append(token.value)
        index += 1
    if current:
        privileges.append(" ".join(current).upper())
    if index >= len(tokens):
        raise SqlError("GRANT without ON")
    index += 1  # skip ON

    level_tokens: List[str] = []
    while index < len(tokens) and not _is_word(tokens[index], "TO"):
        token = tokens[index]
        if token.kind == "punct" and token.value in (".", "*"):
            level_tokens.append(token.value)
        else:
            level_tokens.append(token.value)
        index += 1
    if index >= len(tokens):
        raise SqlError("GRANT without TO")
    level = "".join(level_tokens).lower().strip()
    index += 1  # skip TO

    grant = Grant(line=line, privileges=privileges, level=level)
    while index < len(tokens):
        token = tokens[index]
        if token.kind == "punct" and token.value == ",":
            index += 1
            continue
        if _is_word(token, "WITH"):
            rest = " ".join(t.value.upper() for t in tokens[index:])
            if "GRANT OPTION" in rest:
                grant.with_grant_option = True
            break
        if _is_word(token, "IDENTIFIED"):
            index += 1
            if index < len(tokens) and _is_word(tokens[index], "WITH"):
                index += 1
            if index < len(tokens) and _is_word(tokens[index], "BY"):
                index += 1
            if index < len(tokens) and _is_word(tokens[index], "PASSWORD"):
                grant.identified_by_hash = True
                index += 1
            if index < len(tokens) and tokens[index].kind == "str":
                grant.identified_by = tokens[index].value
                index += 1
            continue
        if _is_word(token, "AS", "REQUIRE", "WITH"):
            # REQUIRE SSL / WITH ... and other trailing clauses: skip the rest
            if _is_word(token, "WITH"):
                continue
            break
        user, next_index = _read_user(tokens, index)
        if user is None:
            index += 1
            continue
        grant.users.append(user)
        index = next_index
    return grant


def parse_create_user(statement: str, line: int) -> Optional[CreateUser]:
    tokens = tokenize(statement)
    if len(tokens) < 3 or not _is_word(tokens[0], "CREATE"):
        return None
    if not _is_word(tokens[1], "USER"):
        return None
    index = 2
    if index < len(tokens) and _is_word(tokens[index], "IF"):
        index += 2  # IF NOT
        if index < len(tokens) and _is_word(tokens[index], "EXISTS"):
            index += 1
    result = CreateUser(line=line, users=[])
    while index < len(tokens):
        token = tokens[index]
        if token.kind == "punct" and token.value == ",":
            index += 1
            continue
        if _is_word(token, "IDENTIFIED"):
            index += 1
            if index < len(tokens) and _is_word(tokens[index], "WITH"):
                index += 1
            if index < len(tokens) and _is_word(tokens[index], "BY"):
                index += 1
                if index < len(tokens) and _is_word(tokens[index], "PASSWORD"):
                    result.identified_by_hash = True
                    index += 1
                if index < len(tokens) and tokens[index].kind == "str":
                    result.identified_by = tokens[index].value
                    index += 1
                continue
            if index < len(tokens) and _is_word(tokens[index], "WITH"):
                # auth plugin name follows, e.g. IDENTIFIED WITH mysql_native_password
                index += 1
                if index < len(tokens) and tokens[index].kind == "word":
                    index += 1
                if index < len(tokens) and _is_word(tokens[index], "BY"):
                    index += 1
                    if index < len(tokens) and tokens[index].kind == "str":
                        result.identified_by = tokens[index].value
                        index += 1
                continue
            if index < len(tokens) and tokens[index].kind == "str":
                result.identified_by = tokens[index].value
                index += 1
            continue
        user, next_index = _read_user(tokens, index)
        if user is None:
            index += 1
            continue
        result.users.append(user)
        index = next_index
    if result.identified_by is None and not result.identified_by_hash:
        result.password_missing = True
    return result
