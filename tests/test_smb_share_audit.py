"""Tests for smb-share-audit checks, parsers and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from smb_share_audit import __version__
from smb_share_audit.cli import main
from smb_share_audit.core import (
    Ace,
    AuditError,
    audit_ace,
    audit_aces,
    audit_file,
    audit_text,
    build_ace,
    classify_access,
    detect_format,
    is_broad,
    is_everyone,
    parse_aces_csv,
    parse_aces_json,
)


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def test_everyone_write_and_read() -> None:
    write = audit_ace(Ace("Finance", "Everyone", "FullControl", "write"))
    assert [(f.code, f.severity) for f in write] == [("everyone_write", "critical")]
    assert write[0].location() == "Finance Everyone (FullControl)"
    assert write[0].message == (
        "Everyone has write access; any user can create, modify or delete content"
    )
    assert write[0].to_dict() == {
        "code": "everyone_write",
        "severity": "critical",
        "share": "Finance",
        "principal": "Everyone",
        "access": "FullControl",
        "inherited": False,
        "message": write[0].message,
    }
    read = audit_ace(Ace("Finance", "Everyone", "Read", "read"))
    assert [(f.code, f.severity) for f in read] == [("everyone_access", "high")]
    assert read[0].message == "Everyone has read access; any user can list and read content"
    for principal in ("everyone", "S-1-1-0", "NT AUTHORITY\\Everyone"):
        assert codes(audit_ace(Ace("S", principal, "Change", "write"))) == ["everyone_write"]
        assert is_everyone(principal)
    assert not is_everyone("Domain Users")


def test_anonymous_access() -> None:
    for principal in ("ANONYMOUS LOGON", "NT AUTHORITY\\Anonymous Logon", "anonymous", "S-1-5-7"):
        findings = audit_ace(Ace("Public", principal, "Change", "write"))
        assert [(f.code, f.severity) for f in findings] == [("anonymous_write", "critical")]
        assert findings[0].message == (
            f"{principal} has write access; anonymous users can modify content"
        )
    read = audit_ace(Ace("Public", "ANONYMOUS LOGON", "Read", "read"))
    assert [(f.code, f.severity) for f in read] == [("anonymous_access", "medium")]
    assert read[0].message == "ANONYMOUS LOGON has read access; anonymous users can read content"


@pytest.mark.parametrize(
    ("principal", "access"),
    [
        ("Domain Users", "Modify"),
        ("Authenticated Users", "Write"),
        ("BUILTIN\\Guests", "Change"),
        ("Domain Computers", "Full"),
        ("Users", "FullControl"),
        ("Guest", "Change"),
        ("S-1-5-21-1-2-3-513", "Write"),
        ("S-1-5-21-1-2-3-515", "Write"),
    ],
)
def test_broad_write(principal: str, access: str) -> None:
    findings = audit_ace(Ace("Apps", principal, access, "write"))
    assert [(f.code, f.severity) for f in findings] == [("broad_write", "high")]
    assert findings[0].message == (
        f"{principal} has write access; this group is broad and can modify content"
    )


def test_privileged_or_read_only_entries_are_clean() -> None:
    assert audit_ace(Ace("Apps", "Domain Admins", "FullControl", "write")) == []
    assert audit_ace(Ace("Apps", "Domain Users", "Read", "read")) == []
    assert audit_ace(Ace("Apps", "Everyone", "NoAccess", "none")) == []
    assert audit_ace(Ace("Apps", "ANONYMOUS LOGON", "None", "none", inherited=True)) == []
    assert audit_aces([]) == []
    assert not is_broad("Domain Admins")
    assert not is_broad("Helpdesk")
    assert not is_broad("S-1-5-32-544")
    assert is_broad("S-1-5-21-1000-2000-513")


def test_inherited_dangerous() -> None:
    findings = audit_ace(Ace("Public", "ANONYMOUS LOGON", "Change", "write", inherited=True))
    assert [(f.code, f.severity) for f in findings] == [
        ("anonymous_write", "critical"),
        ("inherited_dangerous", "high"),
    ]
    assert findings[1].location() == "Public ANONYMOUS LOGON (Change, inherited)"
    assert findings[1].message == (
        "inherited write access for ANONYMOUS LOGON comes from a parent object; "
        "review the parent permissions"
    )
    assert findings[1].to_dict() == {
        "code": "inherited_dangerous",
        "severity": "high",
        "share": "Public",
        "principal": "ANONYMOUS LOGON",
        "access": "Change",
        "inherited": True,
        "message": findings[1].message,
    }
    assert codes(audit_ace(Ace("Apps", "Domain Users", "Modify", "write", inherited=True))) == [
        "broad_write",
        "inherited_dangerous",
    ]
    assert codes(audit_ace(Ace("Apps", "Everyone", "FullControl", "write", inherited=True))) == [
        "everyone_write",
        "inherited_dangerous",
    ]
    assert codes(audit_ace(Ace("Apps", "Everyone", "Read", "read", inherited=True))) == [
        "everyone_access"
    ]
    assert audit_ace(Ace("Apps", "Domain Admins", "FullControl", "write", inherited=True)) == []


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("FullControl", "write"),
        ("Full Control", "write"),
        ("full", "write"),
        ("F", "write"),
        ("Change", "write"),
        ("c", "write"),
        ("Write", "write"),
        ("Modify", "write"),
        ("M", "write"),
        ("Read", "read"),
        ("R", "read"),
        ("Read & Execute", "read"),
        ("ReadAndExecute", "read"),
        ("readonly", "read"),
        ("List", "read"),
        ("None", "none"),
        ("No Access", "none"),
        ("deny", "none"),
        (["Read", "Write"], "write"),
        ("Read, Modify", "write"),
        ("Read|Write", "write"),
        ("Read;Read", "read"),
        ("Deny;Write", "write"),
    ],
)
def test_classify_access(value: object, kind: str) -> None:
    assert classify_access(value) == kind


def test_classify_access_errors() -> None:
    with pytest.raises(AuditError, match="access is empty"):
        classify_access("  ")
    with pytest.raises(AuditError, match="access is empty"):
        classify_access([])
    with pytest.raises(AuditError, match="unknown access value 'SuperUser'"):
        classify_access("Read;SuperUser")
    with pytest.raises(AuditError, match="invalid access entry 5"):
        classify_access(["Read", 5])
    with pytest.raises(AuditError, match="invalid access value 5"):
        classify_access(5)


def test_build_ace_defaults_and_parsing() -> None:
    ace = build_ace(
        {
            "Principal": " Everyone ",
            "Access": "Full Control",
            "Server": "fs01",
            "Path": "D:\\Shares\\Finance",
            "Inherited": "yes",
        },
        "export",
        "ctx",
    )
    assert ace == Ace(
        "export", "Everyone", "Full Control", "write", True, "fs01", "D:\\Shares\\Finance"
    )
    named = build_ace(
        {"Share": " Finance ", "Principal": "Domain Admins", "Access": ["FullControl"]},
        "export",
        "ctx",
    )
    assert named == Ace("Finance", "Domain Admins", "FullControl", "write")
    list_access = build_ace(
        {"principal": "Domain Users", "access": ["Read", "Write"], "inherited": 1},
        "export",
        "ctx",
    )
    assert list_access.access == "Read, Write"
    assert list_access.kind == "write"
    assert list_access.inherited is True
    assert list_access.share == "export"


@pytest.mark.parametrize(
    ("mapping", "match"),
    [
        ({}, "entry has no recognized fields"),
        ({"access": "Read"}, "missing principal"),
        ({"principal": "   ", "access": "Read"}, "missing principal"),
        ({"principal": 5, "access": "Read"}, "invalid principal value"),
        ({"principal": "Everyone"}, "missing access"),
        ({"principal": "Everyone", "access": "  "}, "missing access"),
        ({"principal": "Everyone", "access": "Bogus"}, "unknown access value 'Bogus'"),
        ({"principal": "Everyone", "access": "Read", "share": 5}, "invalid share value"),
        ({"principal": "Everyone", "access": "Read", "server": ["x"]}, "invalid server value"),
        ({"principal": "Everyone", "access": "Read", "path": 5}, "invalid path value"),
        (
            {"principal": "Everyone", "access": "Read", "inherited": "maybe"},
            "invalid inherited value",
        ),
    ],
)
def test_build_ace_errors(mapping: dict[str, object], match: str) -> None:
    with pytest.raises(AuditError, match=match):
        build_ace(mapping, "export", "ctx")


def test_parse_aces_json_shapes() -> None:
    items = [
        {"share": "Finance", "principal": "Everyone", "access": "Read"},
        {"principal": "Domain Users", "access": "Modify", "inherited": True},
    ]
    for text in (json.dumps(items), json.dumps({"aces": items})):
        aces = parse_aces_json(text, "shares.json", "export")
        assert aces == [
            Ace("Finance", "Everyone", "Read", "read"),
            Ace("export", "Domain Users", "Modify", "write", True),
        ]
    single = parse_aces_json('{"principal": "Everyone", "access": "Read"}', "one.json", "one")
    assert single == [Ace("one", "Everyone", "Read", "read")]
    assert parse_aces_json("[]", "shares.json", "x") == []
    assert parse_aces_json('{"aces": []}', "shares.json", "x") == []


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{broken", "invalid JSON"),
        ('"text"', "cannot find share permission entries"),
        ("42", "cannot find share permission entries"),
        ('{"aces": {}}', "'aces' must be a list"),
        ('{"aces": ["bad"]}', "entry 1: entry is not an object"),
        ('[{"principal": "Everyone", "access": "Read"}, 5]', "entry 2: entry is not an object"),
        ('[{"other": 1}]', "entry 1: entry has no recognized fields"),
        ('{"aces": [{"principal": "Everyone"}]}', "entry 1: missing access"),
    ],
)
def test_parse_aces_json_errors(text: str, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_aces_json(text, "shares.json", "export")


def test_parse_aces_csv() -> None:
    text = (
        "Server,Share,Principal,Access,Inherited,Note\n"
        "fs01,Logs,Everyone,Read,yes,x\n"
        ",Drop,Authenticated Users,Write,no,\n"
        ",,BUILTIN\\Guests,Change,,\n"
        "\n"
    )
    aces = parse_aces_csv(text, "legacy.csv", "export")
    assert aces == [
        Ace("Logs", "Everyone", "Read", "read", True, "fs01"),
        Ace("Drop", "Authenticated Users", "Write", "write", False),
        Ace("export", "BUILTIN\\Guests", "Change", "write", False),
    ]
    assert codes(audit_aces(aces)) == ["everyone_access", "broad_write", "broad_write"]


def test_parse_aces_csv_errors() -> None:
    with pytest.raises(AuditError, match="empty CSV"):
        parse_aces_csv("  \n\n", "legacy.csv", "x")
    with pytest.raises(AuditError, match="needs 'principal' and 'access' columns"):
        parse_aces_csv("share,rights\nDrop,Read\n", "legacy.csv", "x")
    with pytest.raises(AuditError, match="needs 'principal' and 'access' columns"):
        parse_aces_csv("principal\nEveryone\n", "legacy.csv", "x")
    with pytest.raises(AuditError, match="legacy.csv: entry 1: missing principal"):
        parse_aces_csv("principal,access\n,Read\n", "legacy.csv", "x")
    with pytest.raises(AuditError, match="legacy.csv: entry 1: missing access"):
        parse_aces_csv("principal,access\nEveryone,\n", "legacy.csv", "x")
    assert parse_aces_csv("principal,access\n\n", "legacy.csv", "x") == []


def test_detect_format_and_text_audit() -> None:
    assert detect_format("shares.json", "") == "json"
    assert detect_format("shares.csv", "") == "csv"
    assert detect_format("export.txt", '[{"principal": "Everyone"}]') == "json"
    assert detect_format("export.txt", '{"aces": []}') == "json"
    assert detect_format("export.txt", "share,principal,access\n") == "csv"
    with pytest.raises(AuditError, match="cannot detect format of empty file"):
        detect_format("export.txt", "  \n")
    text = '{"share": "Finance", "principal": "Everyone", "access": "FullControl"}'
    findings = audit_text(text, "json", "x.json", "x")
    assert [(f.share, f.code) for f in findings] == [("Finance", "everyone_write")]
    with pytest.raises(AuditError, match="unknown input format"):
        audit_text(text, "xml", "x.xml")


def test_audit_file_overrides_and_errors(tmp_path: Path) -> None:
    dummy = tmp_path / "dummy.json"
    dummy.write_text('{"principal": "Everyone", "access": "Read"}', encoding="utf-8")
    with pytest.raises(AuditError, match="unknown input format"):
        audit_file(str(dummy), "xml")
    notes = tmp_path / "notes.txt"
    notes.write_text('{"principal": "ANONYMOUS LOGON", "access": "Change"}\n', encoding="utf-8")
    defaults = audit_file(str(notes))
    assert [(f.share, f.code) for f in defaults] == [("notes", "anonymous_write")]
    table = tmp_path / "shares.dat"
    table.write_text("share,principal,access\nDrop,Domain Users,Read\n", encoding="utf-8")
    assert audit_file(str(table)) == []
    mismatched = tmp_path / "table.json"
    mismatched.write_text("share,principal,access\nDrop,Domain Users,Write\n", encoding="utf-8")
    assert codes(audit_file(str(mismatched), "csv")) == ["broad_write"]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.json"))
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shares = tmp_path / "shares.json"
    shares.write_text(
        json.dumps(
            {
                "aces": [
                    {"share": "Finance", "principal": "Everyone", "access": "FullControl"},
                    {
                        "share": "Apps",
                        "principal": "Domain Users",
                        "access": "Modify",
                        "inherited": True,
                    },
                    {"share": "Apps", "principal": "Domain Admins", "access": "Full"},
                ]
            }
        ),
        encoding="utf-8",
    )
    table = tmp_path / "legacy.csv"
    table.write_text(
        "share,principal,access,inherited\n"
        "Public,ANONYMOUS LOGON,Read,no\n"
        "Public,ANONYMOUS LOGON,Change,yes\n",
        encoding="utf-8",
    )
    assert main([str(table), str(shares)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Findings:\n")
    assert (
        "  [critical] everyone_write Finance Everyone (FullControl): "
        "Everyone has write access; any user can create, modify or delete content" in out
    )
    assert (
        "  [critical] anonymous_write Public ANONYMOUS LOGON (Change, inherited): "
        "ANONYMOUS LOGON has write access; anonymous users can modify content" in out
    )
    assert (
        "  [high] broad_write Apps Domain Users (Modify, inherited): "
        "Domain Users has write access; this group is broad and can modify content" in out
    )
    assert (
        "  [high] inherited_dangerous Apps Domain Users (Modify, inherited): "
        "inherited write access for Domain Users comes from a parent object; "
        "review the parent permissions" in out
    )
    assert (
        "  [high] inherited_dangerous Public ANONYMOUS LOGON (Change, inherited): "
        "inherited write access for ANONYMOUS LOGON comes from a parent object; "
        "review the parent permissions" in out
    )
    assert (
        "  [medium] anonymous_access Public ANONYMOUS LOGON (Read): "
        "ANONYMOUS LOGON has read access; anonymous users can read content" in out
    )
    assert "Summary: 2 critical, 3 high, 1 medium, 0 low - 6 finding(s)" in out
    assert "Domain Admins" not in out

    assert main([str(shares), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"][0] == {
        "code": "everyone_write",
        "severity": "critical",
        "share": "Finance",
        "principal": "Everyone",
        "access": "FullControl",
        "inherited": False,
        "message": "Everyone has write access; any user can create, modify or delete content",
    }
    assert payload["findings"][1]["code"] == "broad_write"
    assert payload["findings"][1]["inherited"] is True
    assert payload["findings"][2]["code"] == "inherited_dangerous"
    assert payload["summary"] == {"critical": 1, "high": 2, "medium": 0, "low": 0, "total": 3}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps({"share": "Private", "principal": "Domain Admins", "access": "FullControl"}),
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "smb-share-audit: error:" in err
    assert "invalid JSON" in err
    assert main([str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_input_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "export.dat"
    table.write_text("share,principal,access\nDrop,Everyone,Read\n", encoding="utf-8")
    assert main([str(table), "--input", "csv"]) == 1
    out = capsys.readouterr().out
    assert (
        "  [high] everyone_access Drop Everyone (Read): "
        "Everyone has read access; any user can list and read content" in out
    )
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "smb-share-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "smb_share_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "smb-share-audit 0.1.0" in completed.stdout
