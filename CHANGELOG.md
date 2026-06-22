# Changelog

All notable changes to `hipaa-assistant` are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The HIPAA regulation text itself is always fetched live from the eCFR API, so it stays current
**without a release**. Entries below cover code, control-catalog, rule, parser, and scope changes,
which are the things a new version delivers.

## [Unreleased]

### Changed
- Renamed the `scan` command to **`review-infra`**, parallel with `review-code`.
- `review-infra` and `review-code` print a **readable, action-first summary by default** (the resource and the
  gap, the recommendation, then the control citation with a link to the verbatim eCFR paragraph). Use **`--json`**
  for machine-readable findings, or **`--out report.html`** (`.md`/`.csv`) for a shareable document; the format
  comes from the extension. Output precedence: `--out` > `--json` > human. The regulation is never paraphrased
  in the output: each finding carries its citation and a verify link to the verbatim eCFR.
- Findings are labeled **`Recommendation`** rather than `Remediation` (advisory framing; the tool is not a
  compliance determination). The machine JSON key stays `remediation`.
- Flags may appear **before or after the path** on `review-infra`, `review-code`, and `report` (for example
  `review-infra <path> --out report.html`), not only before it.
- **Zero-config:** the path is optional for `review-infra`/`review-code`; with none they review the current
  directory, so `hipaa-assistant review-infra` just works.
- `report` no longer scans; it renders findings **JSON** into html/md/csv (format from the `--out` extension)
  and **merges** one or more concatenated JSON arrays, so piping both commands (with `--json`) produces one
  combined report: `{ review-infra infra/ --json; review-code src/ --json; } | report --out report.html`. Added
  `scan.ParseJSON` (the inverse of the JSON output, accepting multiple arrays) as the shared contract.

### Added
- **`install-mcp`** command: `hipaa-assistant install-mcp [--kiro|--claude]` writes the MCP client config
  pointing at this binary's resolved absolute path (merging into any existing `mcpServers`), so wiring the
  assistant is one command. With no flag it prints the snippet.
- **Release + CI:** prebuilt cross-platform binaries via GoReleaser and the release workflow (built on version
  tags), plus a CI workflow (build, vet, gofmt, test) on every push and pull request.
- CLI ergonomics: `hipaa-assistant`, `help`, `-h`, and `--help` now print a command overview with examples to
  stdout and exit 0 (no longer treated as an error); each subcommand's `-h`/`--help` prints its usage line and
  options to stdout and exits 0; an unknown command prints a short error to stderr and points at `--help`.
- `review-code` CLI subcommand: an opt-in, Bedrock-backed review of application source for the cited HIPAA
  code concerns (disabled TLS verification, weak cryptography, hardcoded secrets, ePHI in logs). It keeps only
  findings whose quote is verbatim in the file and whose citation is a recognized concern (anti-hallucination
  gate), prints findings like `review-infra` (readable summary, `--json`, or `--out` report; `--fail-on-findings`
  for CI). Defaults to the current Claude Sonnet (`us.anthropic.claude-sonnet-4-6`) in `us-east-2`; needs AWS
  credentials + Bedrock model access. `review-infra`/`report` remain creds-free, and the tool still embeds no
  model. The MCP `review_code` tool (assistant-driven) is unchanged.

### Changed
- The report's three formats (HTML, Markdown, CSV) now present the **same columns** (Citation, Control,
  Resource, Issue, Recommendation), so switching between the rendered report and the CSV download is not
  confusing. Control combines the label and designation (for example "Encryption and decryption
  (Addressable)") rather than the CSV's former separate Control/Designation columns. HTML renders as a table;
  Markdown as a table; the citation links to the eCFR paragraph in HTML and Markdown.
- The report (`report` and `generate_report`) is now a clean findings table. It previously grouped
  findings under per-control headings, listed each control's NIST/AWS source names, and appended a verbatim
  dump of every cited CFR section, which read as a confusing wall. Each finding now shows its citation,
  source, recommendation, and a link to the exact eCFR paragraph; the report runs fully offline (no eCFR fetch).
- Internal consistency (no duplicated definitions that can drift): a single `catalog.Disclaimer` is used by
  every surface (it was defined three times with divergent wording), and a single `report.ItemsFrom` builds
  report items for both the CLI and the MCP server (the mapping had been duplicated).
- `scan` text output is summary-first and scannable: a one-line summary, resource findings grouped by file
  as a single compact line each, and account-level findings (for example the audit-controls check) collapsed
  to one `Account-level` entry instead of repeating once per file (a multi-stack scan no longer prints the
  same CloudTrail finding N times). `--verbose` shows the full detail.

### Fixed
- `scan`, `report`, and `--format json`/`sarif` now report the **same** findings. Account-level
  deduplication lived only in `scan`'s text output, so `report` and the machine formats re-flattened the raw
  findings and showed account-level findings (for example the CloudTrail audit check) once per scanned file.
  Deduplication now happens in `scan.Paths`, the single source every surface reads.
- Reconciled the HIPAA-eligible service list against the AWS HIPAA Eligible Services Reference (last updated
  2026-05-22), adding ~45 missing services that have CloudFormation resource types. This includes two
  namespace fixes where the CloudFormation namespace differs from the service name: Amazon MQ
  (`AWS::AmazonMQ::*`, not `MQ`) and Amazon Keyspaces (`AWS::Cassandra::*`, not `Keyspaces`), which were
  therefore never matching and would have been wrongly flagged.
- `AWS::CDK::Metadata` is no longer flagged by the service-eligibility check. It is a synthetic construct CDK
  emits on every synthesized template, so it produced a false "service CDK not HIPAA-eligible" finding once
  per stack (for example 13 times on a multi-stack CDK app).
- Amazon OpenSearch Serverless is now recognized as HIPAA-eligible (it was missing from the list, so
  `AWS::OpenSearchServerless::*` resources were wrongly flagged as "not recognized").
- The `scan` Verify link now deep-links to the exact CFR paragraph (for example
  `section-164.312#p-164.312(b)`) instead of the top of the section, using eCFR's `#p-<citation>` anchor.

### Changed
- `review_code` is now assistant-driven and tool-grounded, matching `review_architecture`: the tool returns
  the cited HIPAA concerns and verbatim CFR to check, and the AI assistant performs the code analysis
  (judging whether a path handles ePHI) rather than the tool pattern-matching. This removes the last regex
  in the codebase; regex is no longer used anywhere.
- Refined CFR mappings for precision: network reachability/exposure (publicly accessible RDS, open
  `0.0.0.0/0` security groups, SageMaker internet/VPC access) now maps to **Access control,
  §164.312(a)(1)** (was Transmission security), and in-transit encryption (OpenSearch node-to-node) maps to
  **§164.312(e)(2)(ii) Encryption** (the impl spec) rather than the bare §164.312(e)(1) standard.

### Changed
- The HTML report is now rendered with the standard library `html/template` instead of manual string
  concatenation with `html.EscapeString`. This gives context-aware auto-escaping (HTML body, attributes, the
  Source URL in `href`, and the embedded CSV download as a JavaScript string literal), so an untrusted field
  such as a crafted resource name can never render as live markup. No dependency change; output is unchanged.
- The MCP server now uses the official Model Context Protocol Go SDK
  (`github.com/modelcontextprotocol/go-sdk`) instead of a hand-rolled JSON-RPC implementation. This removes
  the bespoke protocol/transport code (initialize handshake, tools/list, notification and error handling) in
  favor of the maintained, spec-conformant SDK, with tool input schemas generated from typed Go structs. Tool
  behavior, output, and grounding are unchanged. A clean client disconnect now exits 0.

### Added
- Full 164.308(a)(7) contingency-plan standard in the catalog: disaster recovery (B), emergency mode (C),
  testing and revision (D), and criticality analysis (E) as cited guidance with AWS mappings, so
  `find_controls`/`get_regulation` surface them with verbatim CFR. The IaC scanner still only flags the data
  backup plan (A); the others are plan/process and not asserted from a template (no false positives).
- RAG vector/graph store coverage: Amazon Neptune (`Neptune::DBCluster` / `aws_neptune_cluster`, GraphRAG)
  encryption at rest and backups, and Amazon MemoryDB (`MemoryDB::Cluster` / `aws_memorydb_cluster`)
  customer-managed key (§164.312(a)(2)(iv)) and in-transit TLS (§164.312(e)(2)(ii)); plus AWS HealthOmics
  reference store (SseConfig).
- HCLS data-service scan rules for the AWS services that hold ePHI directly: AWS HealthLake FHIR datastore
  (SseConfiguration), AWS HealthImaging datastore (KmsKeyArn), AWS HealthOmics sequence store (SseConfig),
  all cited to §164.312(a)(2)(iv); and Amazon Aurora (`AWS::RDS::DBCluster` / `aws_rds_cluster`, a common RAG
  vector store) encryption at rest and automated backups. HealthLake/HealthImaging/HealthOmics added to the
  recognized HIPAA-eligible services.
- More GenAI scan rules: Amazon Bedrock AgentCore runtime network mode (PUBLIC vs VPC, §164.312(a)(1)),
  Amazon SageMaker endpoint-config volume key, and Amazon Kendra index encryption (§164.312(a)(2)(iv)).
- Live, verbatim eCFR retrieval (`internal/cfr`) with citation, published version date, and source URL;
  results cached by immutable issue date, so the tool is fast and works offline after the first fetch.
- HIPAA Security Rule control catalog covering 45 CFR 164.312 (Technical Safeguards) and the data backup
  plan in 164.308(a)(7)(ii)(A), with AWS service mappings and cited, current sources (NIST SP 800-66 Rev. 2,
  AWS HIPAA Compliance, AWS HIPAA Eligible Services).
- Deterministic lexical retriever behind a `Retriever` interface (a seam for a future semantic layer).
- MCP server (stdio, JSON-RPC 2.0) exposing seven tools: `find_controls`, `get_regulation`, `review_infra`,
  `review_code`, `review_architecture`, `review_posture`, and `generate_report`. Every tool result carries
  the disclaimer plus the verbatim, cited regulation text.
- `review_posture`: reviews already-deployed resources without ever handling credentials (the assistant
  gathers configuration read-only, for example via the AWS MCP Server, and the same cited rules run over it).
- Infrastructure-as-code scanning for CloudFormation (JSON and YAML) and Terraform (HCL), with advisory,
  cited findings and concrete remediation, including the Required vs Addressable nuance.
- Backup/contingency scanning cited to 164.308(a)(7)(ii)(A) (Data backup plan): RDS automated backups
  (`BackupRetentionPeriod`) and DynamoDB point-in-time recovery, in both CloudFormation and Terraform.
- GenAI/analytics resource scanning where the state is observable: Amazon OpenSearch Service (encryption at
  rest, node-to-node encryption, enforced HTTPS), Amazon SageMaker (notebook and Studio-domain internet
  exposure, Studio volume customer-managed key), and Amazon Bedrock (agent and guardrail customer-managed
  keys), in both CloudFormation and Terraform. For services encrypted by default, the missing-CMK finding is
  an Addressable item worded to acknowledge the default.
- Application source review (`internal/code`) for a small set of high-signal patterns: disabled TLS
  verification, weak cryptography, hardcoded credentials, and ePHI written to logs.
- Architecture review (`internal/arch`): maps assistant-identified diagram components to the applicable
  Technical Safeguards and what to verify.
- Self-grounding compliance reports in HTML, Markdown, and CSV (`internal/report`); HTML embeds a
  client-side "Download CSV" button.
- HIPAA service-eligibility check cited to 164.308(b)(1) (Business associate contracts): each
  CloudFormation resource's AWS service is checked against a curated AWS HIPAA Eligible Services list, and an
  advisory finding asks you to confirm any unrecognized service against the reference and your AWS BAA before
  it handles ePHI.
- CLI: `hipaa-assistant mcp | scan [--fail-on-findings] | report [--format html|md|csv] [--out] | version`,
  plus a pre-commit hook and a CI gate driven by `--fail-on-findings`. Each `scan` finding prints a `Verify`
  link to the eCFR source for its cited section.
- Release tooling: GoReleaser v2 and a GitHub Actions workflow that publishes binaries with SLSA
  build-provenance attestation; version is reported via ldflags or the embedded Go build info.

### Security
- CSV report fields are guarded against spreadsheet formula injection (a leading `=`, `+`, `-`, `@`, or
  control character is neutralized). HTML report output is escaped.

### Fixed
- `scan` now fails loudly when an **explicitly named** file does not parse as infrastructure-as-code
  (exit code 2) instead of reporting it as a clean pass; files discovered by walking a directory are
  still skipped silently so mixed-content directories scan cleanly.
- eCFR retrieval derives the CFR part from the requested section instead of assuming part 164.

### Notes
- A credibility audit re-anchored references onto living sources and corrected service mappings.
- Designations are cross-checked against the verbatim CFR by an automated test, so the catalog cannot
  silently drift from the regulation between releases.
