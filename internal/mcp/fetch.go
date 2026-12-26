package mcp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/wgpsec/context1337/internal/auth"
	"github.com/wgpsec/context1337/internal/search"
)

// FetchInput is the unified lite read tool. The resource type is carried by
// the stable ID, so the server routes to the matching detail/file reader.
type FetchInput struct {
	ID        string `json:"id"                         jsonschema:"Stable resource ID from search_security results"`
	Depth     string `json:"depth,omitempty"            jsonschema:"Skill: metadata|summary|full (default summary); vuln: brief|full (default brief)"`
	RefOffset int    `json:"ref_offset,omitempty"       jsonschema:"Skill reference pagination offset (default 0, depth=full only)"`
	RefLimit  int    `json:"ref_limit,omitempty"        jsonschema:"Max skill references to return (default 3, max 20)"`
	Offset    int    `json:"offset,omitempty"           jsonschema:"Dict/payload line or filtered-match offset (default 0)"`
	Limit     int    `json:"limit,omitempty"            jsonschema:"Dict/payload max lines or matches (default 300, max 1000)"`
	Filter    string `json:"filter,omitempty"           jsonschema:"Dict/payload case-insensitive literal substring filter"`
	Pattern   string `json:"pattern,omitempty"          jsonschema:"Dict/payload Go RE2 regex line filter (mutually exclusive with filter)"`
}

// FetchDetailResult is the fetch_security result for skill and vuln resources.
type FetchDetailResult struct {
	GetResult
	Truncated     bool `json:"truncated"`
	NextRefOffset int  `json:"next_ref_offset,omitempty"`
}

// FetchFileResult is the fetch_security result for unfiltered dict/payload reads.
type FetchFileResult struct {
	ID            string `json:"id"`
	Path          string `json:"path"`
	Type          string `json:"type"`
	TotalLines    int    `json:"total_lines"`
	Offset        int    `json:"offset"`
	Limit         int    `json:"limit"`
	ReturnedLines int    `json:"returned_lines"`
	Content       string `json:"content"`
	Truncated     bool   `json:"truncated"`
	NextOffset    int    `json:"next_offset,omitempty"`
}

// FileMatch is one matching line from a filtered dict/payload read.
type FileMatch struct {
	Line    int    `json:"line"`
	Content string `json:"content"`
}

// FetchFilteredFileResult is the fetch_security result for filter/pattern reads.
type FetchFilteredFileResult struct {
	ID              string      `json:"id"`
	Path            string      `json:"path"`
	Type            string      `json:"type"`
	TotalLines      int         `json:"total_lines"`
	TotalMatches    int         `json:"total_matches"`
	Offset          int         `json:"offset"`
	Limit           int         `json:"limit"`
	Matches         []FileMatch `json:"matches"`
	ReturnedMatches int         `json:"returned_matches"`
	Truncated       bool        `json:"truncated"`
	NextOffset      int         `json:"next_offset,omitempty"`
}

const (
	fetchFileDefaultLimit = 300
	fetchFileMaxLimit     = 1000
	fetchRefMaxLimit      = 20
)

// Fetch is the unified lite read entry point. It routes by the {type} segment
// of the stable ID and only accepts stable IDs (legacy name/path lookups stay
// on the full-mode tools).
func (s *Service) Fetch(ctx context.Context, in FetchInput) (any, error) {
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return nil, fmt.Errorf("id is required; use search_security to get a stable resource id")
	}
	idSource, idType, _, err := search.ParseStableID(in.ID)
	if err != nil {
		return nil, err
	}

	switch idType {
	case "skill", "vuln":
		if strings.TrimSpace(in.Filter) != "" || strings.TrimSpace(in.Pattern) != "" || in.Offset != 0 || in.Limit != 0 {
			return nil, fmt.Errorf("filter, pattern, offset, and limit only apply to dict/payload resources")
		}
		if in.RefLimit > fetchRefMaxLimit {
			in.RefLimit = fetchRefMaxLimit
		}
		if in.RefOffset < 0 {
			in.RefOffset = 0
		}
		got, err := s.Get(ctx, GetInput{
			ID: in.ID, Depth: in.Depth,
			RefOffset: in.RefOffset, RefLimit: in.RefLimit,
		})
		if err != nil {
			return nil, err
		}
		result := &FetchDetailResult{GetResult: *got}
		if err := fitFetchDetailBudget(result, in.RefOffset); err != nil {
			return nil, err
		}
		return result, nil

	case "dict", "payload":
		if in.Depth != "" || in.RefOffset != 0 || in.RefLimit != 0 {
			return nil, fmt.Errorf("depth, ref_offset, and ref_limit only apply to skill/vuln resources")
		}
		if in.Filter != "" && in.Pattern != "" {
			return nil, fmt.Errorf("filter and pattern are mutually exclusive")
		}
		var pattern *regexp.Regexp
		if in.Pattern != "" {
			pattern, err = regexp.Compile(in.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid pattern: %w", err)
			}
		}
		if in.Offset < 0 {
			in.Offset = 0
		}
		if in.Limit <= 0 {
			in.Limit = fetchFileDefaultLimit
		}
		if in.Limit > fetchFileMaxLimit {
			in.Limit = fetchFileMaxLimit
		}
		var source lineSource
		var id, typ, path string
		if idSource == "custom" {
			r, err := search.GetByStableID(s.DB, in.ID)
			if err != nil {
				return nil, err
			}
			if r == nil || !auth.FromContext(ctx).AllowsSource(r.Source) {
				return nil, fmt.Errorf("resource id %q not found", in.ID)
			}
			id, typ, path = search.StableID(*r), r.Type, r.Name
			source = contentLineSource(r.Body)
		} else {
			resolvedID, resolvedType, resolvedPath, absPath, err := s.resolveFileResource(ctx, GetFileInput{ID: in.ID})
			if err != nil {
				return nil, err
			}
			id, typ, path = resolvedID, resolvedType, resolvedPath
			source = fileLineSource(absPath)
		}
		if in.Filter != "" || pattern != nil {
			result, err := fetchFilteredSource(source, id, path, typ, in.Filter, pattern, in.Offset, in.Limit)
			if err != nil {
				return nil, err
			}
			if err := fitFetchFilteredFileBudget(result); err != nil {
				return nil, err
			}
			return result, nil
		}
		result, err := fetchPlainSource(source, id, path, typ, in.Offset, in.Limit)
		if err != nil {
			return nil, err
		}
		if err := fitFetchFileBudget(result); err != nil {
			return nil, err
		}
		return result, nil

	default:
		return nil, fmt.Errorf("unsupported resource type %q", idType)
	}
}

type lineSource func(visit func(lineNo int, line string)) (int, error)

func fileLineSource(absPath string) lineSource {
	return func(visit func(lineNo int, line string)) (int, error) {
		return readResourceLines(absPath, visit)
	}
}

func contentLineSource(content string) lineSource {
	return func(visit func(lineNo int, line string)) (int, error) {
		return readContentLines(content, visit), nil
	}
}

func fetchPlainSource(source lineSource, id, path, typ string, offset, limit int) (*FetchFileResult, error) {
	lines := make([]string, 0, limit)
	total, err := source(func(lineNo int, line string) {
		if lineNo <= offset {
			return
		}
		if len(lines) < limit {
			lines = append(lines, line)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", typ, path, err)
	}
	next := 0
	if offset+len(lines) < total {
		next = offset + len(lines)
	}
	return &FetchFileResult{
		ID: id, Path: path, Type: typ,
		TotalLines: total, Offset: offset, Limit: limit,
		ReturnedLines: len(lines), Content: strings.Join(lines, "\n"),
		NextOffset: next,
	}, nil
}

func fetchFilteredSource(source lineSource, id, path, typ, filter string, pattern *regexp.Regexp, offset, limit int) (*FetchFilteredFileResult, error) {
	matches := make([]FileMatch, 0)
	lowerFilter := strings.ToLower(filter)
	totalMatches := 0
	totalLines, err := source(func(lineNo int, line string) {
		matched := false
		if pattern != nil {
			matched = pattern.MatchString(line)
		} else {
			matched = strings.Contains(strings.ToLower(line), lowerFilter)
		}
		if !matched {
			return
		}
		matchIndex := totalMatches
		totalMatches++
		if matchIndex >= offset && len(matches) < limit {
			matches = append(matches, FileMatch{Line: lineNo, Content: line})
		}
	})
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", typ, path, err)
	}
	next := 0
	if offset+len(matches) < totalMatches {
		next = offset + len(matches)
	}
	return &FetchFilteredFileResult{
		ID: id, Path: path, Type: typ,
		TotalLines: totalLines, TotalMatches: totalMatches,
		Offset: offset, Limit: limit,
		Matches: matches, ReturnedMatches: len(matches),
		NextOffset: next,
	}, nil
}

// readContentLines makes an in-memory custom resource body behave like a file
// for offset/limit/filter pagination. It matches readResourceLines' line
// counting: a trailing newline does not create an extra empty line, while an
// empty body has zero lines.
func readContentLines(content string, visit func(lineNo int, line string)) int {
	if content == "" {
		return 0
	}
	rawLines := strings.Split(content, "\n")
	if strings.HasSuffix(content, "\n") {
		rawLines = rawLines[:len(rawLines)-1]
	}
	lineNo := 0
	for _, raw := range rawLines {
		lineNo++
		visit(lineNo, strings.TrimSuffix(raw, "\r"))
	}
	return lineNo
}

// readResourceLines streams a resource file without Scanner's default 64K
// token cap, so long payload lines are counted and returned intact.
func readResourceLines(path string, visit func(lineNo int, line string)) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	reader := bufio.NewReader(f)
	lineNo := 0
	for {
		raw, readErr := reader.ReadString('\n')
		if len(raw) > 0 {
			line := strings.TrimSuffix(raw, "\n")
			line = strings.TrimSuffix(line, "\r")
			lineNo++
			visit(lineNo, line)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return lineNo, readErr
		}
	}
	return lineNo, nil
}
