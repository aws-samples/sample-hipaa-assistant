---
title: "Grounding HIPAA compliance guidance in the Code of Federal Regulations"
subtitle: "An in-workflow, CFR-grounded tool for AWS healthcare and life-sciences startups"
author: "Luka Ralic, Solutions Architect, AWS"
date: "2026-06-18"
category: ["Healthcare", "Security, Identity & Compliance", "Generative AI"]
level: "Technical How-to (200)"
status: "living post — updated as hipaa-agent evolves"
---

# Grounding HIPAA compliance guidance in the Code of Federal Regulations

In this post, we show how we are building `hipaa-agent`, a low-cost, in-workflow tool that gives
healthcare and life-sciences (HCLS) startups on AWS guidance on the HIPAA Security Rule that is
grounded directly in the Code of Federal Regulations (CFR). Every answer is tied to verbatim
regulation text, the published version date, and a source URL the reader can verify. The tool gives
cited guidance; it does not, and cannot, guarantee compliance.

This is a living post. We update it as the project advances through its iterations, so you can follow
the design decisions and the reasoning behind them.

## Why this matters

HCLS startups building on AWS run into the same obstacles. A frequent point of confusion is the
shared-responsibility model: AWS secures the cloud, but the customer secures everything they build in
it. Building and documenting the required controls takes time, and compliance automation (GRC)
platforms commonly cost five figures per year (per third-party pricing summaries; vendors rarely
publish list prices), a real burden for an early-stage company. The costliest risks come from
misconfiguration and weak access controls rather than the regulation itself: IBM's 2025 Cost of a Data
Breach Report found healthcare the costliest industry for breaches for the fourteenth consecutive year,
at a $7.42 million average across organizations of all sizes (an industry indicator, not a
startup-specific figure).

Underneath all of this is an interpretation challenge. The Security Rule is written in deliberately flexible
language: implementation specifications are labeled "Required" or "Addressable," and controls must be
"reasonable and appropriate" for the organization. Translating that into a specific AWS architecture and
configuration is exactly the expertise a small team lacks.

## How hipaa-agent helps

`hipaa-agent` gives a small team three things, in the tools they already use:

- a plain-language answer to "what does the HIPAA Security Rule require here?", grounded in the
  verbatim CFR with a citation, published version date, and source URL;
- a mapping from that requirement to the specific AWS services and configuration that implement it; and
- an automatic check of their infrastructure-as-code that flags potential issues early, each tied to a
  control and a concrete remediation.

Because the reasoning runs in the AI assistant the team already has, and the regulation is fetched
live, this works in their workflow, costs almost nothing to run, and stays current with the law.

## Our approach

`hipaa-agent` is built on four principles.

1. **Grounded directly in the CFR.** Regulation text is fetched live and verbatim from the public
   [eCFR API](https://www.ecfr.gov/developers), never hardcoded or paraphrased. Every result carries its
   citation, the published version date, and a source URL.
2. **Deterministic, citation-exact retrieval.** For legal text, you want exact, traceable, reproducible
   retrieval, not fuzzy similarity. Embedding-based search returns approximate matches, which is the wrong
   tradeoff when every claim must trace to a specific regulatory citation; structured retrieval returns the
   exact section or nothing. A clean interface leaves room to add a semantic layer over the larger
   interpretation corpus later.
3. **Bring your own assistant.** The reasoning layer is the AI assistant the user already runs (Kiro,
   Amazon Q, Claude, Cline). `hipaa-agent` ships no model, so it costs almost nothing to operate and keeps a
   small, auditable surface. The assistant calls deterministic tools; the tools enforce the citations.
4. **Shift compliance left.** Beyond explaining the regulation, the tool is designed to catch code and
   system changes that could introduce a HIPAA compliance risk before they ship, through diff-aware
   checks in the IDE, a pre-commit hook, and a CI gate.

## How it works

```
eCFR (live) + interpretation corpus  ->  grounded core (Go)  ->  MCP server / report / CI  ->  your assistant
   verbatim CFR, cited                   deterministic,            in your workflow             does the reasoning
                                          citation-exact
```

The first component, the `cfr` retrieval package, fetches the current published text of a Title 45
section, parses the verbatim paragraphs, and returns them with everything a reader needs to verify the
source independently:

- the citation, for example `45 CFR 164.312`
- the published version date, read from the eCFR currentness metadata
- a source URL to the official eCFR page

Because regulation text for a given published date never changes, results are cached by immutable date,
so after the first fetch the tool is fast and works offline.

## Designing for trust

Credibility is the product, so we encode it as engineering constraints rather than good intentions:

- The regulation text is never authored by us; it is always the live eCFR text.
- "Required" versus "Addressable" is read from the regulation, not asserted by the tool. As we add the
  control catalog that maps each standard to AWS services, an automated test cross-checks every
  designation in our catalog against the verbatim CFR text, so a mislabeling fails the build.
- The compliance report we generate is self-grounding: it carries the verbatim CFR text and citations
  inline, so a compliance officer can read it directly or paste it into any LLM without the grounding
  being lost.
- The tool never says "compliant." It provides cited guidance, not legal advice.

## What's next

The project ships in iterations, each one usable on its own:

1. Grounded core and guidance: live eCFR retrieval, the control catalog, and an MCP server. (In progress.)
2. Shift-left change analysis: diff-aware checks as an MCP tool, a pre-commit hook, and a CI gate.
3. Existing-state posture and the self-grounding compliance report.
4. Polish and reach: broader regulation scope, an optional web view, and hardened packaging.

We will update this post as each iteration lands.

## Updates

**2026-06-18.** Iteration 1 (grounded core: live eCFR retrieval, the §164.312 control catalog, and the
MCP server with `find_controls` and `get_regulation`) is usable. Iteration 2 has started: a
CloudFormation scanner is available as the `scan_iac` MCP tool and the `hipaa-agent scan` CLI. Each
finding is advisory, cited to a control, and carries concrete remediation plus the Required vs
Addressable nuance, with the verbatim CFR pulled inline. A credibility audit re-anchored our references
onto living sources, and we confirmed the design stays complementary to AWS Continuum (vulnerability
lifecycle) and the AWS MCP Server (live AWS access we compose with for posture scanning, rather than
handling credentials ourselves).

**Iteration 2 progress.** The scanner now covers CloudFormation (JSON and YAML) and Terraform, and the
CLI scans files or directories with an opt-in `--fail-on-findings` exit code. A pre-commit hook and a
CI gate let a team catch a change that could introduce a HIPAA compliance risk before it ships.

## Sources

- HIPAA Security Rule, 45 CFR Part 164 Subpart C, via the eCFR API (the verbatim text this tool
  retrieves and the source of the "Required" / "Addressable" / "reasonable and appropriate" language):
  <https://www.ecfr.gov/current/title-45/part-164>
- IBM, *Cost of a Data Breach Report 2025* (healthcare averages $7.42M, the highest of any industry):
  <https://www.ibm.com/reports/data-breach> (corroborated by HIPAA Journal and Infosecurity Magazine).
- AWS HIPAA Compliance and the HIPAA Eligible Services Reference:
  <https://aws.amazon.com/compliance/hipaa-compliance/> and
  <https://aws.amazon.com/compliance/hipaa-eligible-services-reference/>
- AWS Continuum and the AWS MCP Server (Agent Toolkit for AWS), per the AWS announcements.

Compliance-platform pricing reflects third-party pricing summaries; vendors rarely publish list prices.

## Conclusion

Every startup building on AWS deserves a clear, verifiable answer to what the HIPAA Security Rule asks
and how it maps to their architecture. By grounding guidance directly in the CFR, keeping the reasoning
in the assistant the team already uses, and shifting checks left into the development workflow,
`hipaa-agent` aims to make that guidance accessible and easy to act on.

*`hipaa-agent` provides cited guidance, not legal advice, and does not guarantee HIPAA compliance.
Confirm compliance with qualified counsel and your security and privacy officers.*
