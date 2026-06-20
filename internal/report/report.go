// Package report renders findings into a shareable artifact in three formats:
// Markdown and HTML (a clean, scannable findings list) and CSV (a findings table
// for spreadsheets). Each finding carries its control citation and a link to the
// exact eCFR paragraph so a reader can verify it at the authoritative source.
// The HTML view embeds a "Download CSV" button. Output is guidance, not a
// compliance determination.
package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html/template"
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
	return fmt.Sprintf("Generated %s. Citations link to the eCFR (45 CFR Part 164 Subpart C).",
		time.Now().UTC().Format("2006-01-02"))
}

// Markdown renders a clean, flat findings list: a header, then one entry per
// finding with its citation, source, remediation, and a link to the eCFR
// paragraph. It returns an error only for signature symmetry with HTML and CSV.
func Markdown(items []Item) (string, error) {
	var b strings.Builder
	b.WriteString("# HIPAA Security Rule guidance report\n\n")
	b.WriteString("> " + disclaimer + "\n\n")
	b.WriteString(generatedLine() + "\n\n")
	b.WriteString("> " + catalog.BAAReminder + "\n\n")
	if len(items) == 0 {
		b.WriteString("No potential issues were reported. This is not a guarantee of compliance.\n")
		return b.String(), nil
	}

	fmt.Fprintf(&b, "## Findings (%d)\n\n", len(items))
	for _, item := range items {
		fmt.Fprintf(&b, "- **[%s] %s** — %s\n  - Remediation: %s\n  - Reference: %s\n",
			item.Citation, item.Source, item.Issue, item.Remediation, cfr.CitationSourceURL(item.Citation))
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
	HasItems      bool
	NumItems      int
	Items         []htmlItem
	CSVData       string
}

type htmlItem struct {
	Citation    string
	Control     string
	Source      string
	Issue       string
	Remediation string
	Reference   string
}

// htmlTemplate renders the report. html/template applies context-aware escaping
// automatically: every field is HTML-escaped in element/attribute context, the
// Reference URL is URL-filtered in the href, and CSVData is emitted as a safely
// escaped JavaScript string literal inside the <script> block. CSVData is kept
// a plain string (not template.JS) precisely so it is escaped, not trusted.
var htmlTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>HIPAA Security Rule guidance report</title><style>` +
	`*{box-sizing:border-box}body{margin:0 auto;max-width:1040px;padding:40px 24px;` +
	`background:#fff;color:#1c2733;font:16px/1.65 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}` +
	`h1{font-size:23px;line-height:1.3;margin:0 0 8px;font-weight:600}` +
	`h2{font-size:13px;letter-spacing:.05em;text-transform:uppercase;color:#5b6b7b;margin:36px 0 12px;font-weight:600}` +
	`p{margin:8px 0}a{color:#2156a5;text-decoration:none}a:hover{text-decoration:underline}` +
	`.disclaimer{font-size:14px;color:#5b6b7b;border-left:2px solid #d6dde4;padding:2px 0 2px 14px;margin:12px 0}` +
	`.meta{color:#7a8794;font-size:13px;margin:4px 0}` +
	`table{width:100%;border-collapse:collapse;font-size:14px;margin:8px 0}` +
	`th,td{text-align:left;vertical-align:top;padding:10px 12px;border-bottom:1px solid #e3e8ee}` +
	`th{font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:#5b6b7b}` +
	`td.cite{white-space:nowrap}td.ctrl{color:#33424f}tbody tr:hover{background:#f7f9fb}` +
	`.csv{float:right;font:13px inherit;background:transparent;color:#2156a5;border:1px solid #c8d2dc;border-radius:6px;padding:5px 12px;cursor:pointer}` +
	`.csv:hover{background:#f0f4f8}</style></head><body>` +
	`<h1>HIPAA Security Rule guidance report</h1>` +
	`<p class="disclaimer">{{.Disclaimer}}</p>` +
	`<p class="meta">{{.GeneratedLine}}</p>` +
	`<p class="disclaimer">{{.BAAReminder}}</p>` +
	`<button id="downloadCsv" class="csv">Download CSV</button>` +
	`{{if .HasItems}}` +
	`<h2>Findings ({{.NumItems}})</h2>` +
	`<table><thead><tr><th>Citation</th><th>Control</th><th>Resource</th><th>Issue</th><th>Remediation</th></tr></thead><tbody>` +
	`{{range .Items}}<tr><td class="cite"><a href="{{.Reference}}">{{.Citation}}</a></td>` +
	`<td class="ctrl">{{.Control}}</td><td>{{.Source}}</td><td>{{.Issue}}</td><td>{{.Remediation}}</td></tr>{{end}}` +
	`</tbody></table>` +
	`{{else}}<p>No potential issues were reported. This is not a guarantee of compliance.</p>{{end}}` +
	`<script>const csvData={{.CSVData}};` +
	`document.getElementById("downloadCsv").addEventListener("click",function(){` +
	`var blob=new Blob([csvData],{type:"text/csv"});var a=document.createElement("a");` +
	`a.href=URL.createObjectURL(blob);a.download="hipaa-report.csv";a.click();});</script>` +
	`</body></html>`))

// HTML renders a self-contained report for viewing, with a client-side Download
// CSV button (no server required). It uses html/template for context-aware
// auto-escaping.
func HTML(items []Item) (string, error) {
	csvData, err := CSV(items)
	if err != nil {
		return "", err
	}

	view := htmlView{
		Disclaimer:    disclaimer,
		GeneratedLine: generatedLine(),
		BAAReminder:   catalog.BAAReminder,
		HasItems:      len(items) > 0,
		NumItems:      len(items),
		CSVData:       csvData,
	}
	for _, item := range items {
		control := ""
		if c, ok := catalog.ByCitation(item.Citation); ok {
			control = c.Label + " (" + string(c.Designation) + ")"
		}
		view.Items = append(view.Items, htmlItem{
			Citation:    item.Citation,
			Control:     control,
			Source:      item.Source,
			Issue:       item.Issue,
			Remediation: item.Remediation,
			Reference:   cfr.CitationSourceURL(item.Citation),
		})
	}

	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, view); err != nil {
		return "", err
	}
	return buf.String(), nil
}
