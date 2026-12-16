"""Audit exported SMB share permissions from JSON and CSV files offline."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")

WRITE_TOKENS = frozenset({"fullcontrol", "full", "f", "change", "c", "write", "w", "modify", "m"})
READ_TOKENS = frozenset(
    {"read", "r", "readandexecute", "readexecute", "rx", "readonly", "ro", "list", "listfolder"}
)
NONE_TOKENS = frozenset({"none", "noaccess", "n", "deny", "denied"})

EVERYONE_PRINCIPALS = frozenset({"everyone", "s-1-1-0", "nt authority\\everyone"})
ANONYMOUS_PRINCIPALS = frozenset(
    {"anonymous logon", "nt authority\\anonymous logon", "anonymous", "s-1-5-7"}
)
BROAD_PRINCIPALS = frozenset(
    {
        "authenticated users",
        "nt authority\\authenticated users",
        "domain users",
        "users",
        "builtin\\users",
        "domain computers",
        "guest",
        "guests",
        "builtin\\guests",
        "s-1-5-11",
        "s-1-5-32-545",
        "s-1-5-32-546",
    }
)
BROAD_SID_SUFFIXES = ("-513", "-515")
TRUE_WORDS = frozenset({"1", "true", "yes", "enabled", "on"})
FALSE_WORDS = frozenset({"0", "false", "no", "disabled", "off"})
ACE_FIELDS = frozenset({"server", "share", "path", "principal", "access", "inherited"})


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Ace:
    share: str
    principal: str
    access: str
    kind: str
    inherited: bool = False
    server: str | None = None
    path: str | None = None


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    share: str
    principal: str
    access: str
    inherited: bool
    message: str

    def location(self) -> str:
        suffix = ", inherited" if self.inherited else ""
        return f"{self.share} {self.principal} ({self.access}{suffix})"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "share": self.share,
            "principal": self.principal,
            "access": self.access,
            "inherited": self.inherited,
            "message": self.message,
        }


def normalize_principal(principal: str) -> str:
    """Lowercase a principal name and collapse whitespace."""
    return re.sub(r"\s+", " ", principal.strip().lower())


def is_everyone(principal: str) -> bool:
    return normalize_principal(principal) in EVERYONE_PRINCIPALS


def is_anonymous(principal: str) -> bool:
    return normalize_principal(principal) in ANONYMOUS_PRINCIPALS


def is_broad(principal: str) -> bool:
    """Return True for broad groups other than Everyone and anonymous logon."""
    key = normalize_principal(principal)
    if key in BROAD_PRINCIPALS:
        return True
    return key.startswith("s-1-") and key.endswith(BROAD_SID_SUFFIXES)


def classify_access(value: object, context: str = "entry") -> str:
    """Return write, read or none for an access value or list of values."""
    if isinstance(value, str):
        raw = value
    elif isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise AuditError(f"{context}: invalid access entry {item!r}")
            parts.append(item)
        raw = ";".join(parts)
    else:
        raise AuditError(f"{context}: invalid access value {value!r}")
    tokens = [token.strip() for token in re.split(r"[;|,]", raw) if token.strip()]
    if not tokens:
        raise AuditError(f"{context}: access is empty")
    kinds: set[str] = set()
    for token in tokens:
        key = re.sub(r"[^a-z0-9]", "", token.lower())
        if key in WRITE_TOKENS:
            kinds.add("write")
        elif key in READ_TOKENS:
            kinds.add("read")
        elif key in NONE_TOKENS:
            kinds.add("none")
        else:
            raise AuditError(f"{context}: unknown access value {token!r}")
    if "write" in kinds:
        return "write"
    if "read" in kinds:
        return "read"
    return "none"


def _optional_text(value: object, field: str, context: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    raise AuditError(f"{context}: invalid {field} value {value!r}")


def _parse_bool(value: object, field: str, context: str) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise AuditError(f"{context}: invalid {field} value {value!r}")
    if isinstance(value, str):
        word = value.strip().lower()
        if not word:
            return False
        if word in TRUE_WORDS:
            return True
        if word in FALSE_WORDS:
            return False
    raise AuditError(f"{context}: invalid {field} value {value!r}")


def _access_text(value: object, context: str) -> str:
    if isinstance(value, str):
        return " ".join(value.split())
    if isinstance(value, list):
        items: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise AuditError(f"{context}: invalid access entry {item!r}")
            items.append(item.strip())
        return ", ".join(items)
    raise AuditError(f"{context}: invalid access value {value!r}")


def build_ace(mapping: Mapping[str, object], default_share: str, context: str) -> Ace:
    """Build and validate one permission entry from a mapping of field names to values."""
    lowered: dict[str, object] = {}
    for key, raw in mapping.items():
        lowered[str(key).strip().lower()] = raw
    if not any(key in ACE_FIELDS for key in lowered):
        raise AuditError(f"{context}: entry has no recognized fields")
    raw_principal = lowered.get("principal")
    if raw_principal is None or (isinstance(raw_principal, str) and not raw_principal.strip()):
        raise AuditError(f"{context}: missing principal")
    if not isinstance(raw_principal, str):
        raise AuditError(f"{context}: invalid principal value {raw_principal!r}")
    if lowered.get("access") is None:
        raise AuditError(f"{context}: missing access")
    raw_access = lowered.get("access")
    if isinstance(raw_access, str) and not raw_access.strip():
        raise AuditError(f"{context}: missing access")
    kind = classify_access(raw_access, context)
    share = _optional_text(lowered.get("share"), "share", context) or default_share
    return Ace(
        share=share,
        principal=raw_principal.strip(),
        access=_access_text(raw_access, context),
        kind=kind,
        inherited=_parse_bool(lowered.get("inherited"), "inherited", context),
        server=_optional_text(lowered.get("server"), "server", context),
        path=_optional_text(lowered.get("path"), "path", context),
    )


def parse_aces_json(text: str, source: str, default_share: str) -> list[Ace]:
    """Parse one entry object, a list of entries or an object with an aces list."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{source}: invalid JSON: {exc.msg}") from exc
    if isinstance(data, Mapping) and "aces" in data:
        raw_items = data["aces"]
        if not isinstance(raw_items, list):
            raise AuditError(f"{source}: 'aces' must be a list")
        items: list[object] = raw_items
    elif isinstance(data, list):
        items = data
    elif isinstance(data, Mapping):
        items = [data]
    else:
        raise AuditError(f"{source}: cannot find share permission entries")
    aces: list[Ace] = []
    for number, item in enumerate(items, start=1):
        context = f"{source}: entry {number}"
        if not isinstance(item, Mapping):
            raise AuditError(f"{context}: entry is not an object")
        aces.append(build_ace(item, default_share, context))
    return aces


def parse_aces_csv(text: str, source: str, default_share: str) -> list[Ace]:
    """Parse CSV rows with principal, access and optional share, server, path, inherited."""
    reader = csv.reader(io.StringIO(text))
    header: list[str] | None = None
    aces: list[Ace] = []
    number = 0
    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        if header is None:
            header = [cell.strip().lower() for cell in row]
            if "principal" not in header or "access" not in header:
                raise AuditError(f"{source}: CSV needs 'principal' and 'access' columns")
            continue
        mapping: dict[str, object] = {}
        for position, column in enumerate(header):
            if column and position < len(row):
                mapping[column] = row[position]
        number += 1
        aces.append(build_ace(mapping, default_share, f"{source}: entry {number}"))
    if header is None:
        raise AuditError(f"{source}: empty CSV")
    return aces


def detect_format(source: str, text: str) -> str:
    """Detect json or csv from the file extension and then from the content."""
    suffix = Path(source).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    stripped = text.strip()
    if not stripped:
        raise AuditError(f"{source}: cannot detect format of empty file")
    if stripped.startswith(("[", "{")):
        return "json"
    return "csv"


def audit_ace(ace: Ace) -> list[Finding]:
    """Run every share permission check on one entry."""
    findings: list[Finding] = []

    def add(code: str, severity: str, message: str) -> None:
        findings.append(
            Finding(code, severity, ace.share, ace.principal, ace.access, ace.inherited, message)
        )

    if ace.kind == "none":
        return findings
    everyone = is_everyone(ace.principal)
    anonymous = is_anonymous(ace.principal)
    broad = is_broad(ace.principal)
    if everyone:
        if ace.kind == "write":
            add(
                "everyone_write",
                "critical",
                f"{ace.principal} has write access; any user can create, modify or delete content",
            )
        else:
            add(
                "everyone_access",
                "high",
                f"{ace.principal} has read access; any user can list and read content",
            )
    elif anonymous:
        if ace.kind == "write":
            add(
                "anonymous_write",
                "critical",
                f"{ace.principal} has write access; anonymous users can modify content",
            )
        else:
            add(
                "anonymous_access",
                "medium",
                f"{ace.principal} has read access; anonymous users can read content",
            )
    elif broad and ace.kind == "write":
        add(
            "broad_write",
            "high",
            f"{ace.principal} has write access; this group is broad and can modify content",
        )
    if ace.inherited and ace.kind == "write" and (everyone or anonymous or broad):
        add(
            "inherited_dangerous",
            "high",
            f"inherited write access for {ace.principal} comes from a parent object; "
            "review the parent permissions",
        )
    return findings


def audit_aces(aces: Sequence[Ace]) -> list[Finding]:
    findings: list[Finding] = []
    for ace in aces:
        findings.extend(audit_ace(ace))
    return findings


def audit_text(
    text: str, fmt: str, source: str = "<input>", default_share: str = "<input>"
) -> list[Finding]:
    """Parse text in the given format and audit the entries."""
    if fmt == "json":
        aces = parse_aces_json(text, source, default_share)
    elif fmt == "csv":
        aces = parse_aces_csv(text, source, default_share)
    else:
        raise AuditError(f"{source}: unknown input format {fmt!r}")
    return audit_aces(aces)


def audit_file(path: str, fmt: str = "auto") -> list[Finding]:
    """Read a file, detect its format when needed and audit its entries."""
    path_obj = Path(path)
    name = path_obj.name
    try:
        text = path_obj.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    selected = detect_format(name, text) if fmt == "auto" else fmt
    return audit_text(text, selected, name, path_obj.stem)
