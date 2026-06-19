# HIPAA Assistant

CFR-grounded HIPAA compliance guidance for healthcare and life-sciences startups building on AWS.

`hipaa-assistant` meets developers, AWS Solutions Architects, and compliance officers where they already
work and answers two questions with evidence: **"what does the HIPAA Security Rule actually require,
and how does that map to my AWS architecture?"** and **"would this change introduce a HIPAA compliance
risk?"** Every answer is tied to verbatim Code of Federal Regulations text pulled live from the
[eCFR API](https://www.ecfr.gov/developers), with the citation, the published version date, and a
source URL you can verify yourself.

> [!IMPORTANT]
> This tool provides **cited guidance, not legal advice, and it does not guarantee HIPAA compliance.**
> HIPAA compliance depends on your full environment, policies, and a formal risk analysis. Use this to
> understand the regulation and find potential issues faster; confirm compliance with qualified counsel and your
> security and privacy officers.

## Scope and disclaimer

`hipaa-assistant` currently covers the **HIPAA Security Rule, 45 CFR Part 164 Subpart C, focused on the
Technical Safeguards in §164.312**, the part most directly verifiable from AWS architecture and
configuration. It does not cover all of HIPAA (for example the Privacy Rule, Breach Notification, or
administrative and physical safeguards beyond what is technically verifiable).

It provides **cited guidance, not legal advice, and it does not determine or guarantee HIPAA
compliance.** It never reports a resource as "compliant"; it surfaces potential issues to review, each
tied to verbatim regulation text you can verify. It cannot know which of your resources actually handle
ePHI, so a human must judge applicability. Confirm compliance with qualified counsel and your security
and privacy officers.

## Why

Healthcare startups move fast and rarely have a compliance specialist on staff, yet they still need to
get the HIPAA Security Rule right on AWS. The hard part is translating the regulation's language
("addressable" vs "required," "reasonable and appropriate," all terms from the rule itself) into a
specific AWS architecture and configuration.

`hipaa-assistant` helps by connecting the regulation to the architecture to a concrete action. It answers
what the Security Rule requires, grounded in verbatim CFR with a citation, version date, and source URL
you can verify; maps that requirement to the AWS services that implement it; and checks your
infrastructure-as-code early, flagging potential issues with concrete remediation. It runs in the AI
assistant you already use, costs almost nothing to operate, and **shifts compliance left** so risks are
caught before they ship.

## How it works

```
eCFR (live) + interpretation corpus  ->  grounded core (Go)  ->  MCP server / report / CI  ->  your assistant
   verbatim CFR, cited                   deterministic,            in your workflow             does the reasoning
                                          citation-exact
```

- **Deterministic, citation-exact retrieval.** For legal text you want exact, traceable, reproducible
  retrieval, not fuzzy similarity. The core returns real regulation text or nothing.
- **Bring your own assistant.** Your existing AI assistant (Kiro, Amazon Q, Claude, Cline) is the
  reasoning layer; `hipaa-assistant` ships no model, so it costs nothing to run and keeps a small,
  auditable surface. The assistant calls the tools; the tools enforce the citations.
- **Self-grounding output.** Reports carry the verbatim CFR text and citations inline, so a compliance
  officer can read them directly or paste them into any LLM without the grounding being lost.

See [`docs/architecture.html`](docs/architecture.html) for the current component diagram.

## Status

Early and built in iterations; each iteration ships something usable.

| Iteration | Scope | State |
|---|---|---|
| 1 | Grounded core + guidance: live eCFR retrieval, control catalog, MCP server | core usable |
| 2 | Shift-left change analysis: diff-aware checks (MCP tool, pre-commit, CI gate) | usable (IaC, code, architecture, gate) |
| 3 | Existing-state posture + self-grounding compliance report | report usable; live posture (review_posture) usable |
| 4 | Polish and reach: broader scope, optional web view, hardened packaging | planned |

**Current regulation scope:** the HIPAA Security Rule, 45 CFR Part 164 Subpart C (§164.302–164.318),
the part that is technically actionable on AWS. Scope widens in later iterations.

## Requirements

- Go 1.26+ (to build from source)
- Network access to `www.ecfr.gov` on first run (results are then cached locally and work offline)

## Use it in your assistant (MCP)

Build the binary and point any MCP-capable assistant (Kiro, Amazon Q, Claude, Cline) at it:

```sh
go build -o hipaa-assistant ./cmd/hipaa-assistant
```

Add it to your assistant's MCP configuration:

```json
{
  "mcpServers": {
    "hipaa-assistant": { "command": "/path/to/hipaa-assistant", "args": ["mcp"] }
  }
}
```

Then ask in plain language, for example *"What does HIPAA require for encrypting patient data at
rest on AWS?"* The assistant calls the `find_controls`, `get_regulation`, `scan_iac`, `review_code`, and
`review_architecture` tools, and every answer carries the citation, the published version date, and a
source URL you can verify.

## Review application code

Ask your assistant to review code it has in context, or call `review_code` directly. It flags a few
high-signal, HIPAA-relevant patterns (disabled TLS verification, weak cryptography, hardcoded
credentials, raw ePHI written to logs), each cited to a control with the matched line as evidence.
Code review is judgment-heavy, so this is deliberately conservative and advisory: the assistant
decides whether a given code path actually handles ePHI.

## Review an architecture diagram

Share a diagram with your assistant and ask it to review the design. The assistant identifies the
components and calls `review_architecture`, which returns the HIPAA Security Rule controls that apply
to that architecture and what to verify, cited to the regulation. A diagram shows topology, not
configuration, so this is advisory: it tells you what to confirm, never that the architecture is
compliant. The tool never sees the image; your assistant's vision extracts the components.

## Review live posture

To review resources already deployed in an account, gather their configuration read-only (for example
with the AWS MCP Server) and ask your assistant to call `review_posture`. `hipaa-assistant` runs the same
cited rules over the live resources and **never handles your credentials**: the gathering stays in your
assistant under your own IAM, ideally restricted to read-only.

## Scan infrastructure-as-code

Scan a CloudFormation template for potential HIPAA Security Rule issues, either through the `scan_iac`
tool in your assistant or headless from the CLI:

```sh
hipaa-assistant scan template.json
```

Each finding is advisory and cited to a control, with concrete remediation and the Required vs
Addressable nuance. The scanner flags candidates for review; it cannot know which resources hold ePHI,
and it never reports "compliant." (CloudFormation JSON/YAML and Terraform today.)

## Shift left: pre-commit and CI

Catch a risky change before it ships. The scan accepts files or directories, and `--fail-on-findings`
makes it exit non-zero so it can gate a commit or a pull request.

Pre-commit (using [pre-commit](https://pre-commit.com)), which passes only the changed files:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://gitlab.aws.dev/lralic/sample-hipaa-assistant
    rev: v0.1.0
    hooks:
      - id: hipaa-assistant
```

CI gate (example step):

```sh
go install gitlab.aws.dev/lralic/sample-hipaa-assistant/cmd/hipaa-assistant@latest
hipaa-assistant scan --fail-on-findings infra/
```

Exit codes: `0` no issues (or advisory mode, without the flag); `1` potential issues found with
`--fail-on-findings`; `2` usage or operational error. The gate is opt-in, and findings stay advisory
and cited.

## Generate a compliance report

Produce a portable, self-grounding report for a compliance officer. It carries the findings,
remediation, and the verbatim CFR text inline, so it can be read directly or pasted into any LLM
without losing the grounding.

```sh
hipaa-assistant report --format html --out report.html infra/   # also: --format md | csv
```

HTML is a minimal, reading-oriented page with a built-in Download CSV button; Markdown is convenient
for pull requests and documents; CSV is a findings table for spreadsheets. In an assistant, the
`generate_report` tool returns the Markdown version. The report is guidance, not a determination of
compliance.

## Build and test

```sh
go build ./...        # build
go test ./...          # fast, offline unit tests
HIPAA_AGENT_LIVE=1 go test ./internal/cfr/   # also verify the live eCFR contract
```

## Staying current

- **The regulation updates itself.** CFR text is fetched live from eCFR by published issue date, so
  legal currency requires no new release.
- **Code updates** (control catalog, rules, parsers, scope) ship as tagged releases built by
  [GoReleaser](https://goreleaser.com) with build-provenance attestation. Update with
  `go install gitlab.aws.dev/lralic/sample-hipaa-assistant/cmd/hipaa-assistant@latest` or download a release binary,
  and check your build with `hipaa-assistant version`.
- **Assistant discovery and updates** will go through the official MCP Registry (a `server.json`
  published with the `mcp-publisher` CLI via GitHub OIDC), the standard channel for MCP servers.
- An automated test cross-checks the control catalog against the verbatim CFR, so guidance cannot
  silently drift from the regulation between releases.

## Project layout

```
internal/cfr/    live, verbatim CFR retrieval from eCFR (citation + version + source URL)
docs/            architecture diagram and reference material
.kiro/           build context and decision record
```

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
