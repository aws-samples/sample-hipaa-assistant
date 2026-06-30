// Package cfr retrieves the verbatim text of Code of Federal Regulations
// sections from the public eCFR API (https://www.ecfr.gov).
//
// Credibility is the product: regulation text is always fetched live and
// verbatim, never hardcoded or paraphrased, and every Section carries the
// citation, the published version date, and a source URL the reader can use
// to verify the text independently.
package cfr

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ecfrBaseURL     = "https://www.ecfr.gov"
	userAgentHeader = "hipaa-assistant (HIPAA compliance guidance; +https://github.com/aws-samples/sample-hipaa-assistant)"
	publicWelfare   = "45" // CFR Title 45 (Public Welfare) contains the HIPAA rules.
	issueDateTTL    = 24 * time.Hour
)

// Section is the verbatim text of one CFR section as published on a date.
type Section struct {
	Citation    string
	Heading     string
	Paragraphs  []string
	VersionDate string
	SourceURL   string
}

// Client fetches CFR text from eCFR and caches it on disk keyed by
// (issue date, section). Regulation text for a published date is immutable, so
// the cache never expires and the tool works offline after the first fetch.
type Client struct {
	httpClient  *http.Client
	cacheDir    string
	mu          sync.Mutex // guards latestIssue
	latestIssue string
}

// NewClient returns a Client that caches under the user cache directory,
// falling back to the temp directory.
func NewClient() *Client {
	cacheRoot, err := os.UserCacheDir()
	if err != nil {
		cacheRoot = os.TempDir()
	}
	return &Client{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		cacheDir:   filepath.Join(cacheRoot, "hipaa-assistant", "cfr"),
	}
}

// Section returns the verbatim text of a Title 45 section (e.g. "164.312") as
// published on the latest available issue date.
func (c *Client) Section(ctx context.Context, section string) (*Section, error) {
	issueDate, err := c.latestIssueDate(ctx)
	if err != nil {
		return nil, err
	}
	sectionXML, err := c.fetchSectionXML(ctx, issueDate, section)
	if err != nil {
		return nil, err
	}
	return ParseSection(sectionXML, issueDate, section)
}

func (c *Client) latestIssueDate(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.latestIssue != "" {
		return c.latestIssue, nil
	}
	datePath := filepath.Join(c.cacheDir, "title-"+publicWelfare+"-latest.txt")
	// A recently cached date avoids any network call; the heavy section text is
	// cached separately by immutable issue date.
	if date, ok := readFreshIssueDate(datePath, issueDateTTL); ok {
		c.latestIssue = date
		return date, nil
	}
	date, err := c.fetchLatestIssueDate(ctx)
	if err != nil {
		// Offline fallback: any previously cached date keeps the tool working
		// (and still correct, since past issues are immutable).
		if stale, ok := readIssueDate(datePath); ok {
			c.latestIssue = stale
			return stale, nil
		}
		return "", err
	}
	writeIssueDate(datePath, date)
	c.latestIssue = date
	return date, nil
}

// fetchLatestIssueDate asks eCFR for the latest published issue date of Title 45.
func (c *Client) fetchLatestIssueDate(ctx context.Context) (string, error) {
	titlesJSON, err := c.get(ctx, ecfrBaseURL+"/api/versioner/v1/titles.json")
	if err != nil {
		return "", err
	}
	var titles struct {
		Titles []struct {
			Number          int    `json:"number"`
			LatestIssueDate string `json:"latest_issue_date"`
		} `json:"titles"`
	}
	if err := json.Unmarshal(titlesJSON, &titles); err != nil {
		return "", fmt.Errorf("eCFR titles: %w", err)
	}
	for _, entry := range titles.Titles {
		if strconv.Itoa(entry.Number) == publicWelfare && entry.LatestIssueDate != "" {
			return entry.LatestIssueDate, nil
		}
	}
	return "", fmt.Errorf("eCFR titles: no issue date for title %s", publicWelfare)
}

// readIssueDate returns the cached issue date at path, if present and non-empty.
func readIssueDate(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	if date := strings.TrimSpace(string(data)); date != "" {
		return date, true
	}
	return "", false
}

// readFreshIssueDate returns the cached issue date only if the cache file is
// younger than ttl, so the latest date is re-checked at most once per ttl while
// repeated runs in between need no network.
func readFreshIssueDate(path string, ttl time.Duration) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || time.Since(info.ModTime()) > ttl {
		return "", false
	}
	return readIssueDate(path)
}

// writeIssueDate caches the latest issue date (best effort).
func writeIssueDate(path, date string) {
	// A directory needs its owner traverse (execute) bit, so a <=0600 mode is
	// unusable; 0700 keeps the cache owner-only.
	// nosemgrep: incorrect-default-permission
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		_ = os.WriteFile(path, []byte(date), 0o600)
	}
}

func (c *Client) fetchSectionXML(ctx context.Context, issueDate, section string) ([]byte, error) {
	cachePath := filepath.Join(c.cacheDir, issueDate, section+".xml")
	if cached, err := os.ReadFile(cachePath); err == nil {
		return cached, nil
	}
	url := fmt.Sprintf("%s/api/versioner/v1/full/%s/title-%s.xml?part=%s&section=%s",
		ecfrBaseURL, issueDate, publicWelfare, partOf(section), section)
	sectionXML, err := c.get(ctx, url)
	if err != nil {
		return nil, err
	}
	// A directory needs its owner traverse (execute) bit, so a <=0600 mode is
	// unusable; 0700 keeps the cache owner-only.
	// nosemgrep: incorrect-default-permission
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o700); err == nil {
		_ = os.WriteFile(cachePath, sectionXML, 0o600)
	}
	return sectionXML, nil
}

// partOf returns the CFR part a section belongs to: the digits before the first
// dot (e.g. "164" for "164.312", "160" for "160.103"). The eCFR full-text API
// requires the part alongside the section, so it must match the section rather
// than be hardcoded.
func partOf(section string) string {
	if i := strings.Index(section, "."); i >= 0 {
		return section[:i]
	}
	return section
}

func (c *Client) get(ctx context.Context, url string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", userAgentHeader)
	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("eCFR request: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("eCFR read: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("eCFR %s returned %d", url, response.StatusCode)
	}
	return body, nil
}

// verbatimText strips inline formatting and normalizes layout whitespace while
// preserving the exact words of the regulation.
func verbatimText(raw string) string {
	unescaped := html.UnescapeString(stripTags(raw))
	return strings.Join(strings.Fields(unescaped), " ")
}

// stripTags removes XML/HTML inline tags (everything from a '<' to the next
// '>'), leaving the regulation's words intact. A stray '<' with no closing '>'
// is left as-is.
func stripTags(s string) string {
	for {
		open := strings.IndexByte(s, '<')
		if open < 0 {
			break
		}
		rel := strings.IndexByte(s[open:], '>')
		if rel < 0 {
			break
		}
		s = s[:open] + s[open+rel+1:]
	}
	return s
}

// SectionSourceURL returns the public eCFR URL for a Title 45 section. It
// performs no network call, so callers (for example the CLI scan output) can
// cite a verifiable source even in offline, no-fetch paths.
func SectionSourceURL(section string) string {
	return fmt.Sprintf("%s/current/title-%s/section-%s", ecfrBaseURL, publicWelfare, section)
}

// CitationSourceURL returns the eCFR URL for a citation, deep-linking to the
// paragraph when the citation includes one (for example "164.312(b)" ->
// ".../section-164.312#p-164.312(b)"). eCFR uses "#p-<citation>" anchors for
// paragraphs. A section-only citation returns the plain section URL.
func CitationSourceURL(citation string) string {
	section := citation
	if i := strings.Index(citation, "("); i >= 0 {
		section = citation[:i]
	}
	url := SectionSourceURL(section)
	if section != citation {
		url += "#p-" + citation
	}
	return url
}

// ParseSection turns eCFR section XML (a DIV8 element) into a Section. It is
// exported so other packages can validate their metadata against the verbatim
// regulation text using saved fixtures, without a network call.
func ParseSection(sectionXML []byte, issueDate, section string) (*Section, error) {
	var parsed struct {
		Heading    string `xml:"HEAD"`
		Paragraphs []struct {
			Inner string `xml:",innerxml"`
		} `xml:"P"`
	}
	if err := xml.Unmarshal(sectionXML, &parsed); err != nil {
		return nil, fmt.Errorf("eCFR parse %s: %w", section, err)
	}
	paragraphs := make([]string, 0, len(parsed.Paragraphs))
	for _, block := range parsed.Paragraphs {
		if text := verbatimText(block.Inner); text != "" {
			paragraphs = append(paragraphs, text)
		}
	}
	if len(paragraphs) == 0 {
		return nil, fmt.Errorf("eCFR parse %s: no text found", section)
	}
	return &Section{
		Citation:    "45 CFR " + section,
		Heading:     verbatimText(parsed.Heading),
		Paragraphs:  paragraphs,
		VersionDate: issueDate,
		SourceURL:   SectionSourceURL(section),
	}, nil
}
