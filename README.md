# smb-share-audit

Analyze exported SMB share permissions offline. Read JSON or CSV permission
exports and report `Everyone` access, anonymous read and write, write access
for broad groups such as `Domain Users` or `Authenticated Users`, and
dangerous inherited write permissions.

## Install

```console
$ python -m pip install -e .
$ smb-share-audit --version
smb-share-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ smb-share-audit [--input auto|json|csv] [--format text|json] FILE ...
```

Example with the included JSON and CSV files:

```console
$ smb-share-audit examples/shares.json examples/legacy.csv
Findings:
  [critical] everyone_write Finance Everyone (FullControl): Everyone has write access; any user can create, modify or delete content
  [critical] anonymous_write Public ANONYMOUS LOGON (Change, inherited): ANONYMOUS LOGON has write access; anonymous users can modify content
  [high] broad_write Apps Domain Users (Modify, inherited): Domain Users has write access; this group is broad and can modify content
  [high] inherited_dangerous Apps Domain Users (Modify, inherited): inherited write access for Domain Users comes from a parent object; review the parent permissions
  [high] broad_write Drop Authenticated Users (Write): Authenticated Users has write access; this group is broad and can modify content
  [high] everyone_access Finance Everyone (Read): Everyone has read access; any user can list and read content
  [high] broad_write Logs BUILTIN\Guests (Change): BUILTIN\Guests has write access; this group is broad and can modify content
  [high] everyone_access Logs Everyone (Read, inherited): Everyone has read access; any user can list and read content
  [high] inherited_dangerous Public ANONYMOUS LOGON (Change, inherited): inherited write access for ANONYMOUS LOGON comes from a parent object; review the parent permissions
  [medium] anonymous_access Public ANONYMOUS LOGON (Read): ANONYMOUS LOGON has read access; anonymous users can read content

Summary: 2 critical, 7 high, 1 medium, 0 low - 10 finding(s)
```

The command exits with 1 because it found critical or high findings. Input
with no findings prints `No findings.` and exits 0. Findings are sorted by
severity, then by share name, principal and code.

`--format json` prints a document with `schema_version` 1, the `findings` list
and a `summary`. One finding object looks like this:

```json
{
  "code": "everyone_write",
  "severity": "critical",
  "share": "Finance",
  "principal": "Everyone",
  "access": "FullControl",
  "inherited": false,
  "message": "Everyone has write access; any user can create, modify or delete content"
}
```

For the example files the summary is
`{"critical": 2, "high": 7, "medium": 1, "low": 0, "total": 10}`.

## Input formats

Each permission entry has these fields. Unknown fields are ignored.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `share` | string | file stem | Share name used in findings. |
| `principal` | string | required | User or group name, or a SID. |
| `access` | string or list | required | Access right or list of rights. |
| `inherited` | boolean | false | Whether the entry is inherited from a parent object. |
| `server` | string | none | File server name. Stored only. |
| `path` | string | none | Local path of the share. Stored only. |

Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `enabled`/`disabled` and
`on`/`off` (case-insensitive). An empty value uses the default.

Access values are split on `,`, `;` and `|`. Each token is matched
case-insensitive, and spaces, `-`, `_` and `&` are ignored. A list of values or
a combined value such as `Read, Write` is write access when any token is
write-capable.

| Class | Tokens |
| --- | --- |
| write | `FullControl`, `Full`, `F`, `Change`, `C`, `Write`, `W`, `Modify`, `M` |
| read | `Read`, `R`, `ReadAndExecute`, `Read & Execute`, `RX`, `ReadOnly`, `RO`, `List`, `ListFolder` |
| none | `None`, `NoAccess`, `N`, `Deny`, `Denied` |

Other tokens are rejected as errors.

### JSON

One of these shapes:

- A list of entry objects.
- An object with an `aces` list: `{"aces": [{...}, ...]}`.
- One entry object.

### CSV

The header must contain `principal` and `access` columns (case-insensitive).
Optional columns are `share`, `server`, `path` and `inherited`. Empty cells
use defaults. Extra columns are ignored.

```csv
server,share,principal,access,inherited
fs01,Logs,Everyone,Read,yes
fs01,Drop,Authenticated Users,Write,no
```

File format detection uses the `.json` and `.csv` extensions and then the
content. Use `--input` for other names.

## Principals and checks

Principal names are compared after lowercasing and collapsing whitespace.

- Everyone: `Everyone`, `NT AUTHORITY\Everyone`, `S-1-1-0`.
- Anonymous: `ANONYMOUS LOGON`, `NT AUTHORITY\Anonymous Logon`,
  `anonymous`, `S-1-5-7`.
- Broad groups: `Authenticated Users`, `NT AUTHORITY\Authenticated Users`,
  `Domain Users`, `Users`, `BUILTIN\Users`, `Domain Computers`, `Guest`,
  `Guests`, `BUILTIN\Guests`, SIDs `S-1-5-11`, `S-1-5-32-545`,
  `S-1-5-32-546`, and domain SIDs that end in `-513` (Domain Users) or
  `-515` (Domain Computers).

| Code | Severity | Condition |
| --- | --- | --- |
| `everyone_write` | critical | Everyone has write access. |
| `everyone_access` | high | Everyone has read access only. |
| `anonymous_write` | critical | Anonymous logon has write access. |
| `anonymous_access` | medium | Anonymous logon has read access only. |
| `broad_write` | high | A broad group other than Everyone or anonymous has write access. |
| `inherited_dangerous` | high | `inherited` is true, the principal is Everyone, anonymous or a broad group, and the access is write. |

`Domain Admins`, `Administrators` (`S-1-5-32-544`) and other named groups are
not broad. Access values in the none class, such as `None` or `Deny`, produce
no findings. An entry can produce two findings: for example, inherited
anonymous write access reports `anonymous_write` and `inherited_dangerous`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, invalid JSON, invalid CSV, invalid field value, unknown access value, unknown format or bad arguments. |

## Limits

- The tool reads plain JSON and CSV exports only. It does not connect to SMB
  servers, enumerate shares, read Windows security descriptors or query
  Active Directory.
- Share-level and file-level (NTFS) permissions are not distinguished. The
  export decides which permissions are included. The `server` and `path`
  fields are stored only.
- Principals are matched by name or SID pattern. Group membership is not
  resolved, so a named group that contains Everyone or Domain Users is not
  recognized as broad. Custom groups named like the built-in groups are
  matched by name.
- Inherited read access is not reported as `inherited_dangerous`; only
  inherited write access for broad principals is.
- Access values are matched against the token table. Numeric access masks,
  Windows `icacls` forms like `(F)` or `(OI)(CI)(M)`, and deny ACE precedence
  are not interpreted.
- The rule table is static and heuristic. A finding shows a risky permission
  entry in the export, not a confirmed exposure.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=smb_share_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12 on branches and on `v*`
tags. The `Release` workflow checks the tag against `pyproject.toml`, builds
the wheel and sdist, and creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
