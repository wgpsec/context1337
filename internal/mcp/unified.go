package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wgpsec/context1337/internal/auth"
	"github.com/wgpsec/context1337/internal/search"
	"github.com/wgpsec/context1337/internal/storage"
	"github.com/wgpsec/context1337/internal/usage"
)

// Service holds shared dependencies for all MCP handlers.
type Service struct {
	DB      *sql.DB
	DataDir string
	Usage   *usage.Collector
}

// SkillReference represents a named reference file bundled with a skill.
type SkillReference struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

func extractVulnMeta(metadata string) (severity, product, vendor, versionAffected, fingerprint string) {
	if metadata == "" {
		return
	}
	// Unparseable metadata yields an empty map, so the vuln still lists with the
	// fields it does have instead of dropping out of the result.
	var meta map[string]string
	_ = json.Unmarshal([]byte(metadata), &meta)
	return meta["severity"], meta["product"], meta["vendor"], meta["version_affected"], meta["fingerprint"]
}

func extractSizeMeta(metadata, resourceType string) (bodyLines, refCount, lines int) {
	if metadata == "" {
		return
	}
	dec := json.NewDecoder(strings.NewReader(metadata))
	dec.UseNumber()
	var meta map[string]json.Number
	if err := dec.Decode(&meta); err != nil {
		return
	}
	toInt := func(n json.Number) int {
		v, _ := n.Int64()
		return int(v)
	}
	switch resourceType {
	case "skill":
		return toInt(meta["body_lines"]), toInt(meta["ref_count"]), 0
	case "dict", "payload":
		return 0, 0, toInt(meta["lines"])
	}
	return
}

// splitSkillBody extracts frontmatter and body from a SKILL.md file content.
func splitSkillBody(content string) (string, string, error) {
	if !strings.HasPrefix(content, "---") {
		return "", content, nil
	}
	rest := content[3:]
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return "", content, fmt.Errorf("unclosed frontmatter")
	}
	return strings.TrimSpace(rest[:idx]), rest[idx+4:], nil
}

// relevanceCutoff is the minimum fraction of the best BM25 score a result
// must reach to be included. FTS5 bm25() returns negative values (more
// negative = more relevant). 0.2 means keep results at least 20% as strong
// as the best hit, trimming the long tail of barely-matching documents.
const relevanceCutoff = 0.2

// rankedCandidateLimit is how many FTS candidates a search ranks before
// pagination. It is deliberately far above anything the corpus can match: the
// largest match set any single query reaches here is 664 rows, the whole vuln
// table.
//
// This used to be a real cap — 300 for a cross-type search, `in.Limit` for a
// typed one — and both were wrong for the same reason. Ranking here is not
// order-preserving: trimByRelevance keeps a row only if it clears a cutoff
// derived from the *best* score in the candidate list, and diversifyByType
// interleaves types. So the rank-derived size of the result set is a property
// of the whole candidate list, and reading a prefix of it makes `total` an
// artifact of the window. It showed up as a total that grew as the caller
// paged: `type=vuln, query=rce` reported 300 at offset 0, then 305, 310, ...
// 434 as the window slid past the cap, and a client that stops when
// `offset+limit >= total` would have stopped at 300 with 134 rows unseen.
//
// Ranking whole match sets was measured before being adopted: at 664
// candidates the full fetch costs 1.02-1.24x the 300-row one (rce 3.34ms →
// 3.40ms, the widest match set 4.10ms → 5.08ms), which is the price of total
// describing one result set instead of one window.
//
// The bound still exists so a pathological match set cannot make one call
// unbounded. At 664 rows there is no way to reach it from this corpus.
const rankedCandidateLimit = 100000

// trimByRelevance drops results whose BM25 score falls below relevanceCutoff
// of the globally best raw score while preserving the canonical rank order.
func trimByRelevance(results []search.SearchResult) []search.SearchResult {
	if len(results) <= 1 {
		return results
	}
	best := results[0].Score
	if best >= 0 {
		return results // guard: unexpected non-negative scores
	}
	for _, result := range results[1:] {
		if result.Score >= 0 {
			return results // guard: unexpected non-negative scores
		}
		if result.Score < best {
			best = result.Score
		}
	}
	threshold := best * relevanceCutoff
	trimmed := make([]search.SearchResult, 0, len(results))
	for _, result := range results {
		if result.Score <= threshold {
			trimmed = append(trimmed, result)
		}
	}
	return trimmed
}

// diversifyByType re-orders results so that no single type dominates the top
// positions. It uses round-robin across types, preserving BM25 rank within
// each type bucket. This ensures that a cross-type search for "SQL injection"
// surfaces skills alongside payloads, even when payloads score slightly higher
// due to shorter document length and tag density.
//
// Only applied when the caller did NOT specify a type filter.
func diversifyByType(results []search.SearchResult) []search.SearchResult {
	if len(results) <= 1 {
		return results
	}

	// Split results into per-type buckets, preserving order.
	bucketOrder := []string{} // insertion-ordered type keys
	buckets := map[string][]search.SearchResult{}
	for _, r := range results {
		if _, exists := buckets[r.Type]; !exists {
			bucketOrder = append(bucketOrder, r.Type)
		}
		buckets[r.Type] = append(buckets[r.Type], r)
	}

	if len(bucketOrder) <= 1 {
		return results // single type, nothing to diversify
	}

	// Round-robin merge: pick one from each type in turn.
	out := make([]search.SearchResult, 0, len(results))
	idx := make(map[string]int, len(bucketOrder))
	for len(out) < len(results) {
		progress := false
		for _, typ := range bucketOrder {
			i := idx[typ]
			if i < len(buckets[typ]) {
				out = append(out, buckets[typ][i])
				idx[typ] = i + 1
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	return out
}

// --- search ---

type SearchInput struct {
	Query          string   `json:"query,omitempty"    jsonschema:"Search keywords (omit to list all)"`
	Type           string   `json:"type,omitempty"     jsonschema:"Filter by type: skill|dict|payload|vuln (omit to search every type; vulnerabilities dominate the corpus, so name a type to narrow)"`
	Category       string   `json:"category,omitempty" jsonschema:"Filter by category"`
	Severity       string   `json:"severity,omitempty" jsonschema:"Filter by severity (vuln only): CRITICAL|HIGH|MEDIUM|LOW"`
	Product        string   `json:"product,omitempty"  jsonschema:"Filter by product name (vuln only)"`
	Sources        []string `json:"sources,omitempty"  jsonschema:"Only search these sources: builtin|team|nuclei|custom (exact source match; builtin does not implicitly include nuclei)"`
	ExcludeSources []string `json:"exclude_sources,omitempty" jsonschema:"Exclude these sources: builtin|team|nuclei|custom"`
	Offset         int      `json:"offset,omitempty"   jsonschema:"Pagination offset (default 0)"`
	Limit          int      `json:"limit,omitempty"    jsonschema:"Max results to return (default 20, max 100)"`
}

type ResourceSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Source      string `json:"source"`
	Tags        string `json:"tags,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Product     string `json:"product,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	BodyLines   int    `json:"body_lines,omitempty"`
	RefCount    int    `json:"ref_count,omitempty"`
	Lines       int    `json:"lines,omitempty"`
}

type SearchResult struct {
	SearchVersion       string             `json:"search_version"`
	Status              string             `json:"status"`
	Total               int                `json:"total"`
	Offset              int                `json:"offset"`
	Limit               int                `json:"limit"`
	Items               []ResourceSummary  `json:"items"`
	Hint                string             `json:"hint,omitempty"`
	RetryQueries        []SearchRetryQuery `json:"retry_queries,omitempty"`
	Resolution          *SearchResolution  `json:"resolution,omitempty"`
	AttemptedStrategies []string           `json:"attempted_strategies,omitempty"`
	RetryGuidance       []SearchGuidance   `json:"retry_guidance,omitempty"`
	FallbackAttempted   bool               `json:"fallback_attempted,omitempty"`
	FallbackReason      string             `json:"fallback_reason,omitempty"`
	Truncated           bool               `json:"truncated,omitempty"`
	NextOffset          int                `json:"next_offset,omitempty"`
}

type SearchGuidance struct {
	Action string `json:"action"`
	Reason string `json:"reason"`
}

type SearchTransliteration struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type SearchResolution struct {
	Mode             string                  `json:"mode"`
	OriginalQuery    string                  `json:"original_query"`
	EffectiveQuery   string                  `json:"effective_query"`
	Transliterations []SearchTransliteration `json:"transliterations"`
	DroppedTerms     []string                `json:"dropped_terms,omitempty"`
	Reason           string                  `json:"reason"`
}

type SearchRetryQuery struct {
	Query string `json:"query"`
	Type  string `json:"type,omitempty"`
	// DroppedTerms lists the words the retry left out: the ones that were blocking
	// the original query. Naming them lets the caller add back anything that
	// mattered.
	DroppedTerms []string `json:"dropped_terms,omitempty"`
	// Hits is how many rows this retry matches in this index. It is always at
	// least 1: a candidate that matched nothing is never offered.
	Hits int `json:"hits,omitempty"`
}

func resourceToSummary(r search.Resource) ResourceSummary {
	s := ResourceSummary{
		ID:   search.StableID(r),
		Name: r.Name, Type: r.Type, Description: r.Description,
		Category: r.Category, Source: r.Source,
		Tags: r.Tags,
	}
	if r.Type == "vuln" {
		s.Severity, s.Product, s.Vendor, _, _ = extractVulnMeta(r.Metadata)
	}
	if r.Type == "skill" || r.Type == "dict" || r.Type == "payload" {
		s.BodyLines, s.RefCount, s.Lines = extractSizeMeta(r.Metadata, r.Type)
	}
	return s
}

// searchHint explains a no_match. filterFreeHits is how many rows the same
// query matches once the severity/product filters are dropped; typeFreeHits
// does the same for the type filter. Callers only measure the variant whose
// filter is actually present, so a zero count has no meaning on its own.
func searchHint(in SearchInput, filterFreeHits, typeFreeHits int) string {
	if filterFreeHits > 0 {
		filters := make([]string, 0, 3)
		if in.Type != "" {
			filters = append(filters, "type="+in.Type)
		}
		if in.Severity != "" {
			filters = append(filters, "severity="+search.NormalizeSeverity(in.Severity))
		}
		if in.Product != "" {
			filters = append(filters, "product="+search.NormalizeProduct(in.Product))
		}
		return fmt.Sprintf(
			"no results for %q with %s, but the same query matches %d without the vulnerability filters. "+
				"severity accepts CRITICAL|HIGH|MEDIUM|LOW; product matches normalised names (weblogic also matches weblogic_server). "+
				"Retry without severity/product, or copy a value from a previous search result.",
			in.Query, strings.Join(filters, ", "), filterFreeHits,
		)
	}
	if typeFreeHits > 0 {
		return fmt.Sprintf(
			"no results for %q with type=%s, but the query matches %d without the type filter; retry without type to search across all resource types",
			in.Query, in.Type, typeFreeHits,
		)
	}
	return fmt.Sprintf("no results for %q; try broader or alternative keywords", in.Query)
}

// Search is the shared core search used by full-mode adapters and direct
// callers. It preserves the pre-lite deterministic behavior (exact + pinyin
// fallback, then no_match retry suggestions) without executing focused retries.
func (s *Service) Search(ctx context.Context, in SearchInput) (*SearchResult, error) {
	return s.search(ctx, in, false)
}

// search runs the core query pipeline. The lite search_security wrapper opts
// into the single automatic corpus-verified focused retry.
func (s *Service) search(ctx context.Context, in SearchInput, autoFocusedRetry bool) (out *SearchResult, err error) {
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	if in.Offset < 0 {
		in.Offset = 0
	}
	if in.Type != "" {
		switch in.Type {
		case "skill", "dict", "payload", "vuln":
		default:
			return nil, fmt.Errorf("type must be skill|dict|payload|vuln")
		}
	}
	effectiveSources, denyAllSources, err := effectiveSearchSources(auth.FromContext(ctx), in.Sources, in.ExcludeSources)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Query) != "" {
		defer func() {
			resultCount := 0
			rejectedComplexity := false
			transliterated := false
			var transliterations []usage.SearchTransliteration
			autoRetry := false
			effectiveQuery := ""
			var droppedTerms []string
			if out != nil {
				resultCount = out.Total
				rejectedComplexity = out.Status == "query_too_complex"
				transliterated = out.Resolution != nil && out.Resolution.Mode == "transliterated"
				autoRetry = out.Resolution != nil && out.Resolution.Mode == "focused_retry"
				if transliterated {
					transliterations = make([]usage.SearchTransliteration, len(out.Resolution.Transliterations))
					for index, mapping := range out.Resolution.Transliterations {
						transliterations[index] = usage.SearchTransliteration{From: mapping.From, To: mapping.To}
					}
				}
				if out.Resolution != nil {
					effectiveQuery = out.Resolution.EffectiveQuery
					droppedTerms = append([]string(nil), out.Resolution.DroppedTerms...)
				}
			}
			s.Usage.RecordSearch(usage.SearchObservation{
				Query:              in.Query,
				ResourceType:       in.Type,
				Category:           in.Category,
				Severity:           in.Severity,
				Product:            in.Product,
				ResultCount:        resultCount,
				Failed:             err != nil,
				RejectedComplexity: rejectedComplexity,
				Transliterated:     transliterated,
				Transliterations:   transliterations,
				AutoRetry:          autoRetry,
				EffectiveQuery:     effectiveQuery,
				DroppedTerms:       droppedTerms,
			})
		}()
	}
	if in.Limit <= 0 {
		if in.Type == "vuln" {
			in.Limit = 50
		} else {
			in.Limit = 10
		}
	}
	if denyAllSources {
		return &SearchResult{
			SearchVersion:       search.SearchContractVersion,
			Status:              "no_match",
			Offset:              in.Offset,
			Limit:               in.Limit,
			Items:               []ResourceSummary{},
			Hint:                "no sources available after applying sources/exclude_sources",
			AttemptedStrategies: []string{"exact"},
		}, nil
	}

	// Non-empty query -> FTS5 search
	if in.Query != "" {
		// Ranking (relevance trim, then cross-type diversify) re-orders the
		// candidate list, so every page must be sliced from the same ranked
		// list. Fetching only a page-sized window and passing the caller's
		// offset to SQL made each page a different view of that re-ordering,
		// which repeated rows across pages. Read the whole match set instead and
		// slice the requested page after ranking.
		//
		// Neither the relevance trim nor the diversify can be applied to a
		// prefix: the trim measures every row against the best score in the list
		// it is given, so trimming a page would hide the weaker rows that later
		// pages are made of, and interleaving types needs every type's candidates
		// before any page can be ordered. Both make total, offset and limit
		// describe the result set only if the ranked list is the whole match set.
		window := rankedCandidateLimit
		results, _, fallback, err := search.SearchWithFallback(s.DB, search.SearchQuery{
			Query: in.Query, Type: in.Type, Category: in.Category,
			Sources:  effectiveSources,
			Severity: in.Severity, Product: in.Product,
			// Pagination stays on the exact result set. The fallback rewrites the
			// query, so letting it run on a later page would swap the whole result
			// set under a caller that is paging through the previous one.
			SkipFallback: in.Offset > 0,
			Limit:        window,
		})
		if err != nil {
			var complexityError *search.QueryComplexityError
			if errors.As(err, &complexityError) {
				retries := search.BuildFocusedRetryQueries(complexityError.Groups, in.Type)
				responseRetries := make([]SearchRetryQuery, len(retries))
				for index, retry := range retries {
					responseRetries[index] = SearchRetryQuery{Query: retry.Query, Type: retry.Type}
				}
				return &SearchResult{
					SearchVersion: search.SearchContractVersion,
					Status:        "query_too_complex",
					Offset:        in.Offset,
					Limit:         in.Limit,
					Items:         []ResourceSummary{},
					Hint:          complexityError.Error() + "; split the request into focused searches",
					RetryQueries:  responseRetries,
				}, nil
			}
			return nil, err
		}
		// present ranks the fetched candidates and returns the requested page
		// together with the rank-adjusted total, so total/offset/limit describe
		// the same pageable result set.
		present := func(inResults []search.SearchResult) ([]search.SearchResult, int) {
			inResults = trimByRelevance(inResults)
			if in.Type == "" {
				inResults = diversifyByType(inResults)
			}
			rankedTotal := len(inResults)
			switch {
			case in.Offset >= len(inResults):
				inResults = nil
			case in.Offset > 0:
				inResults = inResults[in.Offset:]
			}
			if len(inResults) > in.Limit {
				inResults = inResults[:in.Limit]
			}
			return inResults, rankedTotal
		}
		summarize := func(inResults []search.SearchResult) []ResourceSummary {
			items := make([]ResourceSummary, len(inResults))
			for i, result := range inResults {
				items[i] = resourceToSummary(result.Resource)
			}
			return items
		}
		if fallback.Used {
			mappings := make([]SearchTransliteration, len(fallback.Transliterations))
			for index, mapping := range fallback.Transliterations {
				mappings[index] = SearchTransliteration{From: mapping.From, To: mapping.To}
			}
			page, rankedTotal := present(results)
			return &SearchResult{
				SearchVersion: search.SearchContractVersion,
				Status:        "matched",
				Total:         rankedTotal,
				Offset:        in.Offset,
				Limit:         in.Limit,
				Items:         summarize(page),
				Hint:          "Exact query returned no results. Showing results after deterministic Chinese-to-pinyin transliteration.",
				Resolution: &SearchResolution{
					Mode: "transliterated", OriginalQuery: in.Query, EffectiveQuery: fallback.Query,
					Transliterations: mappings, Reason: "chinese_context_transliteration",
				},
				AttemptedStrategies: []string{"exact", "pinyin"},
				FallbackAttempted:   true,
				FallbackReason:      "chinese_context_transliteration",
			}, nil
		}
		page, total := present(results)
		out = &SearchResult{
			SearchVersion: search.SearchContractVersion,
			Status:        "matched",
			Total:         total, Offset: in.Offset, Limit: in.Limit, Items: summarize(page),
		}
		if total == 0 {
			out.Status = "no_match"
			// A query that fails only because a vulnerability filter excluded
			// every match needs different guidance from one that cannot reach the
			// corpus at all; measure the filtered-out case before blaming type.
			sources := effectiveSources
			filterFreeHits := 0
			typeFreeHits := 0
			if in.Severity != "" || in.Product != "" {
				filterFreeHits, _ = search.CountMatching(s.DB, search.SearchQuery{
					Query: in.Query, Type: in.Type, Category: in.Category, Sources: sources,
				})
			} else if in.Type != "" {
				typeFreeHits, _ = search.CountMatching(s.DB, search.SearchQuery{
					Query: in.Query, Category: in.Category, Sources: sources,
				})
			}
			out.Hint = searchHint(in, filterFreeHits, typeFreeHits)
			out.AttemptedStrategies = []string{"exact"}
			if fallback.Attempted {
				out.AttemptedStrategies = append(out.AttemptedStrategies, "pinyin")
				// Translation advice is only useful when the corpus genuinely lacks
				// the term; a filter that removed every match is not a language gap.
				if filterFreeHits == 0 {
					out.Hint = "Exact and pinyin searches returned no results. Translate Chinese product or component terms to English, or remove non-essential keywords and retry. " + out.Hint
					out.RetryGuidance = append(out.RetryGuidance, SearchGuidance{
						Action: "translate_to_english", Reason: "chinese_context_not_found",
					})
				}
			}
			if filterFreeHits > 0 {
				out.RetryGuidance = append(out.RetryGuidance, SearchGuidance{
					Action: "relax_vuln_filters", Reason: "filters_excluded_all_results",
				})
			} else {
				out.RetryGuidance = append(out.RetryGuidance, SearchGuidance{
					Action: "reduce_keywords", Reason: "focused_query_returned_no_results",
				})
			}
			// Offer a narrower query built by finding which words block the match.
			// Consecutive no-match queries are the norm for phrasings an agent
			// writes in prose, and which words are responsible is the one thing the
			// caller cannot work out from an empty result set.
			plan, planErr := search.PlanQuery(in.Query)
			if planErr == nil {
				// Candidates are measured against the caller's own filters and type,
				// so "this retry hits" means the caller's follow-up search hits too.
				counter := func(candidate string) (int, error) {
					return search.CountMatching(s.DB, search.SearchQuery{
						Query: candidate, Type: in.Type, Category: in.Category,
						Sources: sources, Severity: in.Severity, Product: in.Product,
					})
				}
				retries := search.BuildNoMatchRetryQueries(plan.Groups, in.Type, counter)
				if len(retries) > 0 {
					out.RetryQueries = make([]SearchRetryQuery, len(retries))
					for index, retry := range retries {
						out.RetryQueries[index] = SearchRetryQuery{
							Query: retry.Query, Type: retry.Type,
							DroppedTerms: retry.DroppedTerms, Hits: retry.Hits,
						}
					}
					out.Hint += "; this query returned nothing, but retry_queries drop the words that blocked it and are verified to match"
					if len(retries[0].DroppedTerms) > 0 {
						out.Hint += fmt.Sprintf(" (dropped: %s)", strings.Join(retries[0].DroppedTerms, ", "))
					}
				}
				if autoFocusedRetry && len(retries) > 0 && in.Offset == 0 {
					retry := selectAutoRetryCandidate(plan, retries)
					retryResults, _, retryErr := search.Search(s.DB, search.SearchQuery{
						Query: retry.Query, Type: in.Type, Category: in.Category,
						Sources: effectiveSources, Severity: in.Severity, Product: in.Product,
						Limit: window, SkipFallback: true,
					})
					if retryErr == nil {
						page, rankedTotal := present(retryResults)
						if rankedTotal > 0 || len(page) > 0 {
							strategies := []string{"exact"}
							if fallback.Attempted {
								strategies = append(strategies, "pinyin")
							}
							strategies = append(strategies, "focused_retry")
							dropped := append([]string(nil), retry.DroppedTerms...)
							hint := fmt.Sprintf(
								"Exact query returned no results. Automatically retried with focused query %q",
								retry.Query,
							)
							if len(dropped) > 0 {
								hint += fmt.Sprintf(" (dropped: %s)", strings.Join(dropped, ", "))
							}
							hint += "."
							return &SearchResult{
								SearchVersion: search.SearchContractVersion,
								Status:        "matched",
								Total:         rankedTotal,
								Offset:        in.Offset,
								Limit:         in.Limit,
								Items:         summarize(page),
								Hint:          hint,
								Resolution: &SearchResolution{
									Mode:           "focused_retry",
									OriginalQuery:  in.Query,
									EffectiveQuery: retry.Query,
									DroppedTerms:   dropped,
									Reason:         "focused_query_auto_retry",
								},
								AttemptedStrategies: strategies,
								FallbackAttempted:   true,
								FallbackReason:      "focused_query_auto_retry",
							}, nil
						}
					}
				}
			}
		}
		return out, nil
	}

	// Empty query -> list
	result, err := search.ListByType(s.DB, search.ListQuery{
		Type: in.Type, Category: in.Category,
		Sources:  effectiveSources,
		Severity: in.Severity, Product: in.Product,
		Offset: in.Offset, Limit: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	items := make([]ResourceSummary, len(result.Items))
	for i, r := range result.Items {
		items[i] = resourceToSummary(r)
	}
	status := "matched"
	if result.Total == 0 {
		status = "no_match"
	}
	return &SearchResult{
		SearchVersion: search.SearchContractVersion,
		Status:        status,
		Total:         result.Total, Offset: in.Offset, Limit: in.Limit, Items: items,
	}, nil
}

// selectAutoRetryCandidate keeps the automatic retry aligned with what the
// caller asked about: among verified retry queries, prefer one that does not
// drop any recognized identity or topic group. The suggestion list itself is
// ordered rarest-first (useful when a caller picks one), but auto-executing
// that order can drop the only topic when filler words happen to appear in a
// document together; only fall back to that order when every candidate drops a
// recognized concept (e.g. a multi-topic query whose subjects don't co-occur).
func selectAutoRetryCandidate(plan search.QueryPlan, retries []search.FocusedRetryQuery) search.FocusedRetryQuery {
	for _, retry := range retries {
		dropped := make(map[string]struct{}, len(retry.DroppedTerms))
		for _, term := range retry.DroppedTerms {
			dropped[term] = struct{}{}
		}
		dropsConcept := false
		for _, group := range plan.Groups {
			if group.Role != search.ConceptRoleIdentity && group.Role != search.ConceptRoleTopic {
				continue
			}
			if _, ok := dropped[group.Original]; ok {
				dropsConcept = true
				break
			}
		}
		if !dropsConcept {
			return retry
		}
	}
	return retries[0]
}

// --- get ---

type GetInput struct {
	ID        string `json:"id,omitempty"         jsonschema:"Stable resource ID from search results"`
	Name      string `json:"name,omitempty"       jsonschema:"Resource name (from search results)"`
	Type      string `json:"type,omitempty"       jsonschema:"Resource type: skill|vuln"`
	Depth     string `json:"depth,omitempty"      jsonschema:"Loading depth. Skill: metadata|summary|full (default summary). Vuln: brief|full (default brief). full includes references (skill) or PoC (vuln)."`
	RefOffset int    `json:"ref_offset,omitempty" jsonschema:"Reference pagination offset (default 0, skill depth=full only)"`
	RefLimit  int    `json:"ref_limit,omitempty"  jsonschema:"Max references to include (default 3, skill depth=full only)"`
}

type GetResult struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Type            string           `json:"type"`
	Description     string           `json:"description"`
	Category        string           `json:"category"`
	Source          string           `json:"source"`
	Tags            string           `json:"tags,omitempty"`
	Body            string           `json:"body,omitempty"`
	References      []SkillReference `json:"references,omitempty"`
	RefTotal        int              `json:"ref_total,omitempty"`
	Severity        string           `json:"severity,omitempty"`
	Product         string           `json:"product,omitempty"`
	Vendor          string           `json:"vendor,omitempty"`
	VersionAffected string           `json:"version_affected,omitempty"`
	Fingerprint     string           `json:"fingerprint,omitempty"`
}

func (s *Service) resolveGetResource(ctx context.Context, in GetInput) (*search.Resource, error) {
	if in.ID == "" {
		if in.Name == "" {
			return nil, fmt.Errorf("id or name is required")
		}
		if in.Type != "skill" && in.Type != "vuln" {
			return nil, fmt.Errorf("type must be skill or vuln (use fetch_security for dict/payload)")
		}

		r, err := search.GetByNameInSources(s.DB, in.Type, in.Name, auth.FromContext(ctx).Sources)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return nil, fmt.Errorf(
				"%s %q not found; try search_security with broader keywords, or omit query to list all %ss",
				in.Type, in.Name, in.Type,
			)
		}
		return r, nil
	}

	_, idType, _, err := search.ParseStableID(in.ID)
	if err != nil {
		return nil, err
	}
	if idType != "skill" && idType != "vuln" {
		return nil, fmt.Errorf("resource ID %q refers to type %s; use fetch_security for dict/payload", in.ID, idType)
	}

	r, err := search.GetByStableID(s.DB, in.ID)
	if err != nil {
		return nil, err
	}
	if r == nil || !auth.FromContext(ctx).AllowsSource(r.Source) {
		return nil, fmt.Errorf("resource ID %q not found; try search_security to get a current stable id", in.ID)
	}
	if in.Type != "" && in.Type != r.Type {
		return nil, fmt.Errorf("type %q conflicts with resource ID type %q", in.Type, r.Type)
	}
	if in.Name != "" && in.Name != r.Name {
		return nil, fmt.Errorf("name %q conflicts with resource ID name %q", in.Name, r.Name)
	}
	return r, nil
}

func (s *Service) Get(ctx context.Context, in GetInput) (*GetResult, error) {
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	in.Depth = strings.ToLower(strings.TrimSpace(in.Depth))
	if in.RefOffset < 0 {
		in.RefOffset = 0
	}
	if in.RefLimit < 0 {
		in.RefLimit = 0
	}
	r, err := s.resolveGetResource(ctx, in)
	if err != nil {
		return nil, err
	}

	result := &GetResult{
		ID:   search.StableID(*r),
		Name: r.Name, Type: r.Type, Description: r.Description,
		Category: r.Category, Source: r.Source,
		Tags: r.Tags,
	}

	switch r.Type {
	case "skill":
		if in.Depth == "" {
			in.Depth = "summary"
		}
		// The index stores paths relative to the resource root; the runtime image
		// only guarantees dataDir, so resolve before touching the filesystem.
		skillFile := storage.ResolveResourcePath(s.DataDir, r.FilePath)
		switch in.Depth {
		case "metadata":
			// No body
		case "summary":
			// Read original SKILL.md body from disk (without tokenized refs)
			if data, err := os.ReadFile(skillFile); err == nil {
				if _, rawBody, fmErr := splitSkillBody(string(data)); fmErr == nil {
					result.Body = strings.TrimSpace(rawBody)
				}
			} else {
				// Fallback: try stripping refs from DB body
				body := r.Body
				if idx := strings.Index(body, "\n\n---\n## [ref] "); idx >= 0 {
					body = body[:idx]
				}
				result.Body = body
			}
			// Include ref_total so caller knows references exist
			if refs, err := storage.ReadReferences(filepath.Dir(skillFile)); err == nil && len(refs) > 0 {
				result.RefTotal = len(refs)
			}
		case "full":
			// Read original SKILL.md body from disk (without concatenated refs)
			if data, err := os.ReadFile(skillFile); err == nil {
				if _, rawBody, fmErr := splitSkillBody(string(data)); fmErr == nil {
					result.Body = strings.TrimSpace(rawBody)
				}
			} else {
				// Fallback for custom skills with no on-disk file: use DB body
				body := r.Body
				if idx := strings.Index(body, "\n\n---\n## [ref] "); idx >= 0 {
					body = body[:idx]
				}
				result.Body = body
			}
			// Load references with pagination
			refs, err := storage.ReadReferences(filepath.Dir(skillFile))
			if err == nil && len(refs) > 0 {
				result.RefTotal = len(refs)
				start := in.RefOffset
				if start < 0 {
					start = 0
				}
				if start > len(refs) {
					start = len(refs)
				}
				limit := in.RefLimit
				if limit <= 0 {
					limit = 3
				}
				end := start + limit
				if end > len(refs) {
					end = len(refs)
				}
				result.References = make([]SkillReference, end-start)
				for i, ref := range refs[start:end] {
					result.References[i] = SkillReference{Name: ref.Name, Content: ref.Content}
				}
			}
		default:
			return nil, fmt.Errorf("depth must be metadata|summary|full for skills")
		}
	case "vuln":
		if in.Depth == "" {
			in.Depth = "brief"
		}
		severity, product, vendor, versionAffected, fingerprint := extractVulnMeta(r.Metadata)
		result.Severity = severity
		result.Product = product
		result.Vendor = vendor
		result.VersionAffected = versionAffected
		switch in.Depth {
		case "brief":
			// No body — structured fields + description only
		case "full":
			result.Body = r.Body
			result.Fingerprint = fingerprint
			// For nuclei templates, append raw YAML so LLM gets HTTP requests/payloads.
			// These paths are written by the loader at runtime, so they are
			// already absolute; resolving keeps old relative rows working too.
			if r.Source == "nuclei" && r.FilePath != "" {
				if data, err := os.ReadFile(storage.ResolveResourcePath(s.DataDir, r.FilePath)); err == nil {
					result.Body = r.Body + "\n\n---\n# Nuclei Template\n```yaml\n" + string(data) + "\n```"
				}
			}
		default:
			return nil, fmt.Errorf("depth must be brief|full for vulnerabilities")
		}
	}

	return result, nil
}
