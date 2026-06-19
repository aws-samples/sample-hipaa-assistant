// Package report renders findings into a compliance-officer artifact in three
// formats: Markdown and HTML (both self-grounding, carrying the verbatim CFR
// text and citations inline so they can be read or pasted into any LLM without
// losing grounding) and CSV (a findings table for spreadsheets). The HTML view
// embeds a "Download CSV" button so one file serves viewing and export. Output
// is guidance, not a compliance determination.
package report

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
)

const disclaimer = "Guidance only. This is not legal advice and does not guarantee HIPAA compliance. " +
	"It identifies potential items to review against the HIPAA Security Rule; confirm compliance with " +
	"qualified counsel and your security and privacy officers."

// Item is one potential issue tied to a control citation.
type Item struct {
	Source      string
	Citation    string
	Issue       string
	Remediation string
}

// Regulations supplies verbatim CFR section text (cfr.Client satisfies it).
type Regulations interface {
	Section(ctx context.Context, section string) (*cfr.Section, error)
}

func generatedLine() string {
	return fmt.Sprintf("Generated %s. Regulation text retrieved live from the eCFR (45 CFR Part 164 Subpart C).",
		time.Now().UTC().Format("2006-01-02"))
}

// group buckets items by citation and returns the citations in sorted order.
func group(items []Item) ([]string, map[string][]Item) {
	grouped := map[string][]Item{}
	var citations []string
	for _, item := range items {
		if _, seen := grouped[item.Citation]; !seen {
			citations = append(citations, item.Citation)
		}
		grouped[item.Citation] = append(grouped[item.Citation], item)
	}
	sort.Strings(citations)
	return citations, grouped
}

// citedSections returns the distinct CFR sections behind the citations, in order.
func citedSections(citations []string) []string {
	var sections []string
	seen := map[string]bool{}
	for _, citation := range citations {
		if control, ok := catalog.ByCitation(citation); ok && !seen[control.Section] {
			seen[control.Section] = true
			sections = append(sections, control.Section)
		}
	}
	return sections
}

func formatSources(sources []catalog.Source) string {
	return catalog.FormatSources(sources)
}

// Markdown renders a self-grounding report; verbatim CFR text is appended once.
func Markdown(ctx context.Context, items []Item, regs Regulations) (string, error) {
	var b strings.Builder
	b.WriteString("# HIPAA Security Rule guidance report\n\n")
	b.WriteString("> " + disclaimer + "\n\n")
	b.WriteString(generatedLine() + "\n\n")
	b.WriteString("> " + catalog.BAAReminder + "\n\n")
	b.WriteString("> " + catalog.JourneyNote + "\n\n")
	if len(items) == 0 {
		b.WriteString("No potential issues were reported. This is not a guarantee of compliance.\n")
		return b.String(), nil
	}

	citations, grouped := group(items)
	fmt.Fprintf(&b, "## Summary\n\n%d potential item(s) across %d control(s).\n\n", len(items), len(citations))
	b.WriteString("## Findings by control\n\n")
	for _, citation := range citations {
		if control, ok := catalog.ByCitation(citation); ok {
			fmt.Fprintf(&b, "### %s %s (%s)\n\nSources: %s\n\n", citation, control.Label, control.Designation, formatSources(control.Sources))
		} else {
			fmt.Fprintf(&b, "### %s\n\n", citation)
		}
		for _, item := range grouped[citation] {
			fmt.Fprintf(&b, "- **%s** — %s\n  - Remediation: %s\n", item.Source, item.Issue, item.Remediation)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Verbatim regulation text\n\n")
	for _, section := range citedSections(citations) {
		sec, err := regs.Section(ctx, section)
		if err != nil {
			return "", fmt.Errorf("retrieve %s: %w", section, err)
		}
		fmt.Fprintf(&b, "### %s\n\nCitation: %s | Version: %s | Source: %s\n\n", sec.Heading, sec.Citation, sec.VersionDate, sec.SourceURL)
		for _, paragraph := range sec.Paragraphs {
			b.WriteString("> " + paragraph + "\n\n")
		}
	}
	return b.String(), nil
}

// csvSafe neutralizes spreadsheet formula injection. A spreadsheet treats a
// cell beginning with =, +, -, @, or a control character as a formula, so any
// such field (for example a crafted resource name in Source) is prefixed with a
// single quote. Field quoting and escaping is handled by encoding/csv.
func csvSafe(field string) string {
	if field == "" {
		return field
	}
	switch field[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + field
	}
	return field
}

// CSV renders the findings as a table for spreadsheets.
func CSV(items []Item) (string, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"Source", "Citation", "Control", "Designation", "Issue", "Remediation"}); err != nil {
		return "", err
	}
	for _, item := range items {
		control, _ := catalog.ByCitation(item.Citation)
		row := []string{item.Source, item.Citation, control.Label, string(control.Designation), item.Issue, item.Remediation}
		for i, field := range row {
			row[i] = csvSafe(field)
		}
		if err := w.Write(row); err != nil {
			return "", err
		}
	}
	w.Flush()
	return buf.String(), w.Error()
}

// HTML renders a self-contained, self-grounding report for viewing, with a
// client-side Download CSV button (no server required).
func HTML(ctx context.Context, items []Item, regs Regulations) (string, error) {
	csvData, err := CSV(items)
	if err != nil {
		return "", err
	}
	csvLiteral, err := json.Marshal(csvData)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width, initial-scale=1">`)
	b.WriteString(`<title>HIPAA Security Rule guidance report</title><style>`)
	b.WriteString(`*{box-sizing:border-box}body{margin:0 auto;max-width:720px;padding:40px 24px;`)
	b.WriteString(`background:#fff;color:#1c2733;font:16px/1.65 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}`)
	b.WriteString(`h1{font-size:23px;line-height:1.3;margin:0 0 8px;font-weight:600}`)
	b.WriteString(`h2{font-size:13px;letter-spacing:.05em;text-transform:uppercase;color:#5b6b7b;margin:36px 0 12px;font-weight:600}`)
	b.WriteString(`h3{font-size:16px;margin:24px 0 4px;font-weight:600}`)
	b.WriteString(`p{margin:8px 0}a{color:#2156a5;text-decoration:none}a:hover{text-decoration:underline}`)
	b.WriteString(`.disclaimer{font-size:14px;color:#5b6b7b;border-left:2px solid #d6dde4;padding:2px 0 2px 14px;margin:12px 0}`)
	b.WriteString(`.meta{color:#7a8794;font-size:13px;margin:4px 0}.sources{color:#7a8794;font-size:13px;margin:2px 0 10px}`)
	b.WriteString(`ul{padding-left:20px;margin:8px 0}li{margin:10px 0}`)
	b.WriteString(`blockquote{margin:10px 0;padding:10px 16px;border-left:3px solid #d6dde4;background:#f7f9fb;color:#33424f;border-radius:0 4px 4px 0}`)
	b.WriteString(`.csv{float:right;font:13px inherit;background:transparent;color:#2156a5;border:1px solid #c8d2dc;border-radius:6px;padding:5px 12px;cursor:pointer}`)
	b.WriteString(`.csv:hover{background:#f0f4f8}</style></head><body>`)

	b.WriteString(`<h1>HIPAA Security Rule guidance report</h1>`)
	b.WriteString(`<p class="disclaimer">` + html.EscapeString(disclaimer) + `</p>`)
	b.WriteString(`<p class="meta">` + html.EscapeString(generatedLine()) + `</p>`)
	b.WriteString(`<p class="disclaimer">` + html.EscapeString(catalog.BAAReminder) + `</p>`)
	b.WriteString(`<p class="disclaimer">` + html.EscapeString(catalog.JourneyNote) + `</p>`)
	b.WriteString(`<button id="downloadCsv" class="csv">Download CSV</button>`)

	if len(items) == 0 {
		b.WriteString(`<p>No potential issues were reported. This is not a guarantee of compliance.</p>`)
	} else {
		citations, grouped := group(items)
		fmt.Fprintf(&b, `<h2>Summary</h2><p>%d potential item(s) across %d control(s).</p>`, len(items), len(citations))
		b.WriteString(`<h2>Findings by control</h2>`)
		for _, citation := range citations {
			if control, ok := catalog.ByCitation(citation); ok {
				fmt.Fprintf(&b, `<h3>%s %s (%s)</h3>`, html.EscapeString(citation), html.EscapeString(control.Label), html.EscapeString(string(control.Designation)))
				b.WriteString(`<p class="sources">Sources: ` + html.EscapeString(formatSources(control.Sources)) + `</p>`)
			} else {
				fmt.Fprintf(&b, `<h3>%s</h3>`, html.EscapeString(citation))
			}
			b.WriteString("<ul>")
			for _, item := range grouped[citation] {
				fmt.Fprintf(&b, `<li><strong>%s</strong> — %s<br>Remediation: %s</li>`,
					html.EscapeString(item.Source), html.EscapeString(item.Issue), html.EscapeString(item.Remediation))
			}
			b.WriteString("</ul>")
		}

		b.WriteString(`<h2>Verbatim regulation text</h2>`)
		for _, section := range citedSections(citations) {
			sec, err := regs.Section(ctx, section)
			if err != nil {
				return "", fmt.Errorf("retrieve %s: %w", section, err)
			}
			fmt.Fprintf(&b, `<h3>%s</h3><p class="meta">Citation: %s | Version: %s | Source: <a href="%s">%s</a></p>`,
				html.EscapeString(sec.Heading), html.EscapeString(sec.Citation), html.EscapeString(sec.VersionDate),
				html.EscapeString(sec.SourceURL), html.EscapeString(sec.SourceURL))
			for _, paragraph := range sec.Paragraphs {
				b.WriteString(`<blockquote>` + html.EscapeString(paragraph) + `</blockquote>`)
			}
		}
	}

	b.WriteString(`<script>const csvData=` + string(csvLiteral) + `;`)
	b.WriteString(`document.getElementById("downloadCsv").addEventListener("click",function(){`)
	b.WriteString(`var blob=new Blob([csvData],{type:"text/csv"});var a=document.createElement("a");`)
	b.WriteString(`a.href=URL.createObjectURL(blob);a.download="hipaa-report.csv";a.click();});</script>`)
	b.WriteString(`</body></html>`)
	return b.String(), nil
}
