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
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const disclaimer = catalog.Disclaimer + " It identifies potential items to review against the HIPAA " +
	"Security Rule; confirm compliance with qualified counsel and your security and privacy officers."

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

// ItemsFrom flattens scan results into report items, the single mapping shared
// by the CLI and the MCP server. It labels each finding's source: account-level
// findings (for example audit controls) as "Account-level", and resource
// findings as "<file>: <resource> (<type>)" — the file prefix is omitted when
// scanning a single in-memory document (no path), as the MCP server does.
func ItemsFrom(results []scan.Result) []Item {
	var items []Item
	for _, r := range results {
		for _, f := range r.Findings {
			source := "Account-level"
			if f.Resource != iac.TemplateScope {
				source = f.Resource
				if r.Path != "" && r.Path != scan.AccountScope {
					source = r.Path + ": " + f.Resource
				}
				if f.Type != "" {
					source += " (" + f.Type + ")"
				}
			}
			items = append(items, Item{Source: source, Citation: f.Citation, Issue: f.Issue, Remediation: f.Remediation})
		}
	}
	return items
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
			fmt.Fprintf(&b, "### %s %s (%s)\n\nSources: %s\n\n", citation, control.Label, control.Designation, catalog.FormatSources(control.Sources))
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

// htmlView is the data model rendered by htmlTemplate.
type htmlView struct {
	Disclaimer    string
	GeneratedLine string
	BAAReminder   string
	JourneyNote   string
	HasItems      bool
	NumItems      int
	NumControls   int
	Controls      []htmlControl
	Sections      []htmlSection
	CSVData       string
}

type htmlControl struct {
	Citation    string
	HasControl  bool
	Label       string
	Designation string
	Sources     string
	Items       []Item
}

type htmlSection struct {
	Heading     string
	Citation    string
	VersionDate string
	SourceURL   string
	Paragraphs  []string
}

// htmlTemplate renders the report. html/template applies context-aware escaping
// automatically: every field is HTML-escaped in element/attribute context, the
// Source URL is URL-filtered in the href, and CSVData is emitted as a safely
// escaped JavaScript string literal inside the <script> block. CSVData is kept
// a plain string (not template.JS) precisely so it is escaped, not trusted.
var htmlTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>HIPAA Security Rule guidance report</title><style>` +
	`*{box-sizing:border-box}body{margin:0 auto;max-width:720px;padding:40px 24px;` +
	`background:#fff;color:#1c2733;font:16px/1.65 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}` +
	`h1{font-size:23px;line-height:1.3;margin:0 0 8px;font-weight:600}` +
	`h2{font-size:13px;letter-spacing:.05em;text-transform:uppercase;color:#5b6b7b;margin:36px 0 12px;font-weight:600}` +
	`h3{font-size:16px;margin:24px 0 4px;font-weight:600}` +
	`p{margin:8px 0}a{color:#2156a5;text-decoration:none}a:hover{text-decoration:underline}` +
	`.disclaimer{font-size:14px;color:#5b6b7b;border-left:2px solid #d6dde4;padding:2px 0 2px 14px;margin:12px 0}` +
	`.meta{color:#7a8794;font-size:13px;margin:4px 0}.sources{color:#7a8794;font-size:13px;margin:2px 0 10px}` +
	`ul{padding-left:20px;margin:8px 0}li{margin:10px 0}` +
	`blockquote{margin:10px 0;padding:10px 16px;border-left:3px solid #d6dde4;background:#f7f9fb;color:#33424f;border-radius:0 4px 4px 0}` +
	`.csv{float:right;font:13px inherit;background:transparent;color:#2156a5;border:1px solid #c8d2dc;border-radius:6px;padding:5px 12px;cursor:pointer}` +
	`.csv:hover{background:#f0f4f8}</style></head><body>` +
	`<h1>HIPAA Security Rule guidance report</h1>` +
	`<p class="disclaimer">{{.Disclaimer}}</p>` +
	`<p class="meta">{{.GeneratedLine}}</p>` +
	`<p class="disclaimer">{{.BAAReminder}}</p>` +
	`<p class="disclaimer">{{.JourneyNote}}</p>` +
	`<button id="downloadCsv" class="csv">Download CSV</button>` +
	`{{if .HasItems}}` +
	`<h2>Summary</h2><p>{{.NumItems}} potential item(s) across {{.NumControls}} control(s).</p>` +
	`<h2>Findings by control</h2>` +
	`{{range .Controls}}` +
	`{{if .HasControl}}<h3>{{.Citation}} {{.Label}} ({{.Designation}})</h3><p class="sources">Sources: {{.Sources}}</p>` +
	`{{else}}<h3>{{.Citation}}</h3>{{end}}` +
	`<ul>{{range .Items}}<li><strong>{{.Source}}</strong> &mdash; {{.Issue}}<br>Remediation: {{.Remediation}}</li>{{end}}</ul>` +
	`{{end}}` +
	`<h2>Verbatim regulation text</h2>` +
	`{{range .Sections}}` +
	`<h3>{{.Heading}}</h3><p class="meta">Citation: {{.Citation}} | Version: {{.VersionDate}} | Source: <a href="{{.SourceURL}}">{{.SourceURL}}</a></p>` +
	`{{range .Paragraphs}}<blockquote>{{.}}</blockquote>{{end}}` +
	`{{end}}` +
	`{{else}}<p>No potential issues were reported. This is not a guarantee of compliance.</p>{{end}}` +
	`<script>const csvData={{.CSVData}};` +
	`document.getElementById("downloadCsv").addEventListener("click",function(){` +
	`var blob=new Blob([csvData],{type:"text/csv"});var a=document.createElement("a");` +
	`a.href=URL.createObjectURL(blob);a.download="hipaa-report.csv";a.click();});</script>` +
	`</body></html>`))

// HTML renders a self-contained, self-grounding report for viewing, with a
// client-side Download CSV button (no server required). It uses html/template
// for context-aware auto-escaping.
func HTML(ctx context.Context, items []Item, regs Regulations) (string, error) {
	csvData, err := CSV(items)
	if err != nil {
		return "", err
	}

	view := htmlView{
		Disclaimer:    disclaimer,
		GeneratedLine: generatedLine(),
		BAAReminder:   catalog.BAAReminder,
		JourneyNote:   catalog.JourneyNote,
		HasItems:      len(items) > 0,
		CSVData:       csvData,
	}

	if view.HasItems {
		citations, grouped := group(items)
		view.NumItems = len(items)
		view.NumControls = len(citations)
		for _, citation := range citations {
			c := htmlControl{Citation: citation, Items: grouped[citation]}
			if control, ok := catalog.ByCitation(citation); ok {
				c.HasControl = true
				c.Label = control.Label
				c.Designation = string(control.Designation)
				c.Sources = catalog.FormatSources(control.Sources)
			}
			view.Controls = append(view.Controls, c)
		}
		for _, section := range citedSections(citations) {
			sec, err := regs.Section(ctx, section)
			if err != nil {
				return "", fmt.Errorf("retrieve %s: %w", section, err)
			}
			view.Sections = append(view.Sections, htmlSection{
				Heading:     sec.Heading,
				Citation:    sec.Citation,
				VersionDate: sec.VersionDate,
				SourceURL:   sec.SourceURL,
				Paragraphs:  sec.Paragraphs,
			})
		}
	}

	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, view); err != nil {
		return "", err
	}
	return buf.String(), nil
}
