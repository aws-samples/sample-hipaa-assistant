# Changelog

All notable changes to `hipaa-assistant` are documented here.

The HIPAA regulation text itself is always fetched live from the eCFR API, so it stays current
**without a release**. Entries below cover code, control-catalog, rule, and scope changes, which are
the things a new version delivers.

## [Unreleased]

### Added
- Live, verbatim eCFR retrieval (`internal/cfr`) with citation, published version date, and source URL.
- HIPAA Security Rule control catalog for 45 CFR 164.312 with AWS service mappings and cited, current sources.
- Deterministic lexical retriever behind a `Retriever` interface (seam for a future semantic layer).
- MCP server (stdio) with tools `find_controls`, `get_regulation`, and `scan_iac`.
- Infrastructure-as-code scanning: CloudFormation (JSON and YAML) and Terraform, with advisory,
  cited findings and concrete remediation (including the Required vs Addressable nuance).
- `hipaa-assistant scan` CLI and `hipaa-assistant version`.

### Notes
- A credibility audit re-anchored references onto living sources and corrected service mappings.
- Designations are cross-checked against the verbatim CFR by an automated test, so the catalog cannot
  silently drift from the regulation between releases.
