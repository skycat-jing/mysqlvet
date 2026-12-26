"""Rules for mysqlvet: my.cnf settings and GRANT / CREATE USER statements."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .cnf import Option, mysqld_options, parse_bool, parse_cnf
from .sql import CreateUser, Grant, SqlError, parse_create_user, parse_grant, split_statements

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "skip-grant-tables": "high",
    "bind-all": "high",
    "grant-all-privileges": "high",
    "grant-root-remote": "high",
    "grant-anonymous": "high",
    "local-infile": "medium",
    "secure-file-priv-empty": "medium",
    "ssl-disabled": "medium",
    "old-auth-plugin": "medium",
    "symbolic-links": "medium",
    "grant-grant-option": "medium",
    "grant-wildcard-host": "medium",
    "grant-identified-plaintext": "medium",
    "grant-create-user-no-password": "medium",
    "grant-global-admin": "medium",
    "log-bin-trust-function-creators": "low",
    "grant-old-password-hash": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

CNF_RULES = {
    "skip-grant-tables",
    "bind-all",
    "local-infile",
    "secure-file-priv-empty",
    "ssl-disabled",
    "old-auth-plugin",
    "symbolic-links",
    "log-bin-trust-function-creators",
}

SQL_RULES = {
    "grant-all-privileges",
    "grant-root-remote",
    "grant-anonymous",
    "grant-grant-option",
    "grant-wildcard-host",
    "grant-identified-plaintext",
    "grant-create-user-no-password",
    "grant-global-admin",
    "grant-old-password-hash",
}

GLOBAL_ADMIN = {"SUPER", "FILE", "SHUTDOWN", "CREATE USER", "REPLICATION SLAVE"}

OLD_PASSWORD_HASH_LENGTHS = (16,)


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, line: int, message: str, subject: str = "", source: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
        source=source,
    )


def _flag(options: Dict[str, Option], name: str, default: bool = False) -> Optional[bool]:
    option = options.get(name)
    if option is None:
        return None
    if option.value == "":
        return True  # a bare flag in my.cnf means on
    value = parse_bool(option.value)
    return value if value is not None else default


def analyse_cnf(text: str) -> List[Finding]:
    options = mysqld_options(parse_cnf(text))
    findings: List[Finding] = []

    grant_tables = _flag(options, "skip_grant_tables")
    if grant_tables:
        findings.append(
            _finding(
                "skip-grant-tables",
                options["skip_grant_tables"].line,
                "skip-grant-tables starts the server without privilege checks for any client",
            )
        )

    bind = options.get("bind_address")
    if bind is not None and bind.value.strip() in ("0.0.0.0", "*", "::"):
        findings.append(
            _finding(
                "bind-all",
                bind.line,
                f"bind-address = {bind.value} listens on every interface; bind 127.0.0.1 or a private address",
                bind.value,
            )
        )

    local_infile = _flag(options, "local_infile")
    if local_infile:
        findings.append(
            _finding(
                "local-infile",
                options["local_infile"].line,
                "local_infile = 1 lets clients ask the server to read local files with LOAD DATA LOCAL",
            )
        )

    secure_file_priv = options.get("secure_file_priv")
    if secure_file_priv is not None and secure_file_priv.value.strip() == "":
        findings.append(
            _finding(
                "secure-file-priv-empty",
                secure_file_priv.line,
                "secure_file_priv = '' allows IMPORT/LOAD DATA/INTO OUTFILE in any directory",
            )
        )

    ssl = options.get("have_ssl") or options.get("have_openssl") or options.get("ssl")
    if ssl is not None and parse_bool(ssl.value) is False:
        findings.append(
            _finding(
                "ssl-disabled",
                ssl.line,
                f"{ssl.name} = {ssl.value} turns off TLS for client connections",
            )
        )

    plugin = options.get("default_authentication_plugin")
    if plugin is not None and plugin.value.strip().lower() in ("mysql_native_password", "mysql_old_password"):
        findings.append(
            _finding(
                "old-auth-plugin",
                plugin.line,
                f"default_authentication_plugin = {plugin.value} uses a legacy password plugin; use caching_sha2_password",
            )
        )

    symbolic = _flag(options, "symbolic_links") or _flag(options, "symbolic-links")
    if symbolic:
        findings.append(
            _finding(
                "symbolic-links",
                (options.get("symbolic_links") or options.get("symbolic-links")).line,
                "symbolic-links lets a database or table point at a file outside the data directory",
            )
        )

    trust = _flag(options, "log_bin_trust_function_creators")
    if trust:
        findings.append(
            _finding(
                "log-bin-trust-function-creators",
                options["log_bin_trust_function_creators"].line,
                "log_bin_trust_function_creators = 1 lets users create stored functions without SUPER",
            )
        )

    return findings


def _user_label(user) -> str:
    return f"{user.user}@{user.host}"


def _is_wildcard_host(host: str) -> bool:
    # a subnet pattern such as 10.0.0.% is a normal, bounded grant; only a
    # host that matches everything is reported
    return host in ("%", "", "0.0.0.0", "::", "*") or host.startswith("%")


def _looks_like_old_hash(value: str) -> bool:
    text = value[1:] if value.startswith("*") else value
    return len(text) == 16 and all(c in "0123456789abcdefABCDEF" for c in text)


def analyse_sql(text: str) -> List[Finding]:
    findings: List[Finding] = []
    for statement, line in split_statements(text):
        upper = statement.lstrip().upper()
        if upper.startswith("GRANT"):
            try:
                grant = parse_grant(statement, line)
            except SqlError:
                continue
            if grant is None:
                continue
            findings.extend(_grant_findings(grant))
        elif upper.startswith("CREATE USER"):
            try:
                created = parse_create_user(statement, line)
            except SqlError:
                continue
            if created is None:
                continue
            findings.extend(_create_user_findings(created))
    return findings


def _grant_findings(grant: Grant) -> List[Finding]:
    findings: List[Finding] = []
    privileges = [p.upper().replace("  ", " ") for p in grant.privileges]
    all_privileges = any(p in ("ALL", "ALL PRIVILEGES") for p in privileges)
    global_level = grant.level in ("*.*", "*.*.*")

    for user in grant.users:
        subject = _user_label(user)
        if all_privileges and global_level:
            findings.append(
                _finding(
                    "grant-all-privileges",
                    grant.line,
                    "ALL PRIVILEGES ON *.* gives the account every privilege on every database",
                    subject,
                )
            )
        if user.user.lower() == "root" and user.host not in ("localhost", "127.0.0.1", "::1"):
            findings.append(
                _finding(
                    "grant-root-remote",
                    grant.line,
                    f"root is granted from host {user.host!r}; root should only connect from localhost",
                    subject,
                )
            )
        if user.user == "":
            findings.append(
                _finding(
                    "grant-anonymous",
                    grant.line,
                    "an empty user name is the anonymous account; drop it",
                    subject,
                )
            )
        if _is_wildcard_host(user.host):
            findings.append(
                _finding(
                    "grant-wildcard-host",
                    grant.line,
                    f"host {user.host!r} matches every host; restrict it to the address the app uses",
                    subject,
                )
            )
        if grant.with_grant_option:
            findings.append(
                _finding(
                    "grant-grant-option",
                    grant.line,
                    "WITH GRANT OPTION lets this account hand its privileges to other accounts",
                    subject,
                )
            )
        if grant.identified_by is not None and not grant.identified_by_hash:
            findings.append(
                _finding(
                    "grant-identified-plaintext",
                    grant.line,
                    "GRANT ... IDENTIFIED BY 'password' stores a password in the SQL file in clear text",
                    subject,
                )
            )
        if grant.identified_by_hash and _looks_like_old_hash(grant.identified_by):
            findings.append(
                _finding(
                    "grant-old-password-hash",
                    grant.line,
                    "the password hash is the old 16-character MySQL 3.x format",
                    subject,
                )
            )
        admin = sorted({p for p in privileges if p in GLOBAL_ADMIN})
        if admin and global_level and not all_privileges:
            findings.append(
                _finding(
                    "grant-global-admin",
                    grant.line,
                    "global administrative privilege: " + ", ".join(admin),
                    subject,
                )
            )
    return findings


def _create_user_findings(created: CreateUser) -> List[Finding]:
    findings: List[Finding] = []
    for user in created.users:
        subject = _user_label(user)
        if created.password_missing:
            findings.append(
                _finding(
                    "grant-create-user-no-password",
                    created.line,
                    "CREATE USER without IDENTIFIED BY creates an account with no password",
                    subject,
                )
            )
        if _is_wildcard_host(user.host):
            findings.append(
                _finding(
                    "grant-wildcard-host",
                    created.line,
                    f"host {user.host!r} matches every host; restrict it to the address the app uses",
                    subject,
                )
            )
        if user.user == "":
            findings.append(
                _finding(
                    "grant-anonymous",
                    created.line,
                    "an empty user name is the anonymous account; drop it",
                    subject,
                )
            )
        if created.identified_by_hash and created.identified_by and _looks_like_old_hash(created.identified_by):
            findings.append(
                _finding(
                    "grant-old-password-hash",
                    created.line,
                    "the password hash is the old 16-character MySQL 3.x format",
                    subject,
                )
            )
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )
