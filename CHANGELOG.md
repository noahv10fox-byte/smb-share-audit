# Changelog

## [0.1.0] - 2026-12-16

### Added
- `smb-share-audit` command for exported SMB share permissions in JSON and CSV.
- JSON input as one entry object, a list of entries or `{"aces": [...]}`.
- CSV input with required `principal` and `access` columns and optional
  `server`, `share`, `path` and `inherited`.
- Checks for Everyone access, anonymous read and write, broad group write and
  dangerous inherited write permissions.
- Text and JSON output with `schema_version` 1.
