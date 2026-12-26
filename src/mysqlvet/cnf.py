"""Reader for MySQL option files (my.cnf)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


class CnfError(ValueError):
    """A my.cnf line could not be parsed."""


@dataclass
class Option:
    section: str
    name: str
    value: str
    line: int


def parse_cnf(text: str) -> List[Option]:
    """Parse the simple key=value form of my.cnf.

    Section headers (`[mysqld]`) set the current group. `#` and `;` start a
    comment at the beginning of a line; MySQL's option parser also strips
    trailing comments only when the value is not quoted, which we follow
    for values that do not start with a quote.
    """
    options: List[Option] = []
    section = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            section = line[1 : line.index("]")].strip().lower()
            continue
        if "=" in line:
            name, _, value = line.partition("=")
            name = name.strip().lower().replace("-", "_")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            else:
                for marker in (" #", "\t#", " ;", "\t;"):
                    if marker in value:
                        value = value[: value.index(marker)].strip()
            options.append(Option(section=section, name=name, value=value, line=number))
        else:
            name = line.lower().replace("-", "_")
            options.append(Option(section=section, name=name, value="", line=number))
    return options


def mysqld_options(options: List[Option]) -> Dict[str, Option]:
    """Last value wins, only for the mysqld/mariadb/server groups."""
    values: Dict[str, Option] = {}
    for option in options:
        if option.section in ("mysqld", "mariadb", "server"):
            values[option.name] = option
    return values


def parse_bool(value: str) -> Optional[bool]:
    text = value.strip().lower()
    if text in ("1", "on", "true", "yes", "enabled"):
        return True
    if text in ("0", "off", "false", "no", "disabled"):
        return False
    return None


def split_list(value: str) -> List[str]:
    return [part.strip() for part in value.replace(",", " ").split() if part.strip()]


def parse_size(value: str) -> Optional[int]:
    text = value.strip().lower().replace(" ", "")
    units = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
    if not text:
        return None
    suffix = text[-1]
    if suffix in units:
        try:
            return int(float(text[:-1]) * units[suffix])
        except ValueError:
            return None
    try:
        return int(text)
    except ValueError:
        return None
