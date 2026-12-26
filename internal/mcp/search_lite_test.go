package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/wgpsec/context1337/internal/auth"
	"github.com/wgpsec/context1337/internal/search"
	"github.com/wgpsec/context1337/internal/usage"
)

func TestSearch_SourceFilterExactAndExclusions(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "vuln", Name: "NUCLEI-SRCMARKER", Source: "nuclei",
		Description: "srcmarker nuclei entry", Body: "srcmarker nuclei entry",
	}); err != nil {
		t.Fatal(err)
	}
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "SRCMARKER-SKILL", Source: "builtin",
		Description: "srcmarker builtin skill", Body: "srcmarker builtin skill",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	builtinOnly, err := svc.Search(ctx, SearchInput{Query: "srcmarker", Sources: []string{"builtin"}})
	if err != nil {
		t.Fatal(err)
	}
	if builtinOnly.Status != "matched" || len(builtinOnly.Items) != 1 || builtinOnly.Items[0].Source != "builtin" {
		t.Fatalf("sources=[builtin] = %#v, want only builtin", builtinOnly)
	}

	both, err := svc.Search(ctx, SearchInput{Query: "srcmarker", Sources: []string{"builtin", "nuclei"}})
	if err != nil {
		t.Fatal(err)
	}
	if both.Total != 2 {
		t.Fatalf("sources=[builtin,nuclei] total = %d, want 2", both.Total)
	}

	excluded, err := svc.Search(ctx, SearchInput{Query: "srcmarker", ExcludeSources: []string{"builtin"}})
	if err != nil {
		t.Fatal(err)
	}
	if excluded.Total != 1 || excluded.Items[0].Source != "nuclei" {
		t.Fatalf("exclude builtin = %#v, want only nuclei", excluded)
	}
}

func TestSearch_SourceFilterRespectsPrincipalAndEmptyIntersectionIsNoMatch(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "TEAM-SRCMARKER", Source: "team",
		Description: "srcmarker team skill", Body: "srcmarker team skill",
	}); err != nil {
		t.Fatal(err)
	}
	restricted := auth.WithPrincipal(context.Background(), auth.NewPrincipal("pub", auth.AccessRead, []string{auth.SourceBuiltin}))

	// A restricted key asking for team must get a real zero result, not the
	// unrestricted empty-Sources search of every source.
	none, err := svc.Search(restricted, SearchInput{Query: "srcmarker", Sources: []string{"team"}})
	if err != nil {
		t.Fatal(err)
	}
	if none.Status != "no_match" || none.Total != 0 || len(none.Items) != 0 {
		t.Fatalf("unauthorized source request = %#v, want no_match", none)
	}

	// Excluding every source must also short-circuit, not become unrestricted.
	allExcluded, err := svc.Search(restricted, SearchInput{
		Query:          "srcmarker",
		ExcludeSources: []string{"builtin", "nuclei", "team", "custom"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if allExcluded.Status != "no_match" || allExcluded.Total != 0 {
		t.Fatalf("all sources excluded = %#v, want no_match", allExcluded)
	}
}

func TestSearch_SourceFilterExplicitBuiltinDoesNotIncludeNucleiForBuiltinGrant(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "vuln", Name: "NUCLEI-GRANTMARKER", Source: "nuclei",
		Description: "grantmarker nuclei", Body: "grantmarker nuclei",
	}); err != nil {
		t.Fatal(err)
	}
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "BUILTIN-GRANTMARKER", Source: "builtin",
		Description: "grantmarker builtin", Body: "grantmarker builtin",
	}); err != nil {
		t.Fatal(err)
	}
	// A key granted builtin is allowed to read nuclei too, but an explicit
	// sources=["builtin"] filter must still match only the builtin column.
	ctx := auth.WithPrincipal(context.Background(), auth.NewPrincipal("pub", auth.AccessRead, []string{auth.SourceBuiltin}))
	builtinOnly, err := svc.Search(ctx, SearchInput{Query: "grantmarker", Sources: []string{"builtin"}})
	if err != nil {
		t.Fatal(err)
	}
	if builtinOnly.Total != 1 || builtinOnly.Items[0].Source != "builtin" {
		t.Fatalf("sources=[builtin] with builtin grant = %#v, want only builtin", builtinOnly)
	}
	nucleiOnly, err := svc.Search(ctx, SearchInput{Query: "grantmarker", Sources: []string{"nuclei"}})
	if err != nil {
		t.Fatal(err)
	}
	if nucleiOnly.Total != 1 || nucleiOnly.Items[0].Source != "nuclei" {
		t.Fatalf("sources=[nuclei] with builtin grant = %#v, want nuclei allowed by grant expansion", nucleiOnly)
	}
}

func TestSearch_SourceFilterRejectsUnknownSource(t *testing.T) {
	svc := setupUnifiedTest(t)
	if _, err := svc.Search(context.Background(), SearchInput{Query: "sql", Sources: []string{"bogus"}}); err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("err = %v, want source validation error", err)
	}
}

func TestSearch_AutoRetryFocusedQueryIsTransparent(t *testing.T) {
	svc := setupUnifiedTest(t)
	result, err := svc.searchSecurityLite(context.Background(), SearchInput{Query: "sql注入 怎么 利用", Type: "skill"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "matched" || result.Total == 0 || len(result.Items) == 0 {
		t.Fatalf("result = %#v, want auto-retry match", result)
	}
	if result.Resolution == nil || result.Resolution.Mode != "focused_retry" {
		t.Fatalf("resolution = %#v, want focused_retry", result.Resolution)
	}
	if result.Resolution.OriginalQuery != "sql注入 怎么 利用" || result.Resolution.EffectiveQuery != "sql注入" {
		t.Fatalf("resolution query map = %#v", result.Resolution)
	}
	if fmt.Sprint(result.Resolution.DroppedTerms) != "[怎么 利用]" {
		t.Fatalf("dropped_terms = %v, want [怎么 利用]", result.Resolution.DroppedTerms)
	}
	if !result.FallbackAttempted || result.FallbackReason != "focused_query_auto_retry" {
		t.Fatalf("fallback flags = attempted:%v reason:%q", result.FallbackAttempted, result.FallbackReason)
	}
	if result.SearchVersion != "security-concepts-v7" {
		t.Fatalf("search_version = %q, want security-concepts-v7", result.SearchVersion)
	}
	if fmt.Sprint(result.AttemptedStrategies) != "[exact pinyin focused_retry]" {
		t.Fatalf("attempted strategies = %v, want [exact pinyin focused_retry]", result.AttemptedStrategies)
	}
	if len(result.RetryQueries) != 0 {
		t.Fatalf("auto-retry response kept retry_queries: %#v", result.RetryQueries)
	}
	if !strings.Contains(result.Hint, "sql注入") || !strings.Contains(result.Hint, "怎么") {
		t.Fatalf("hint = %q, want effective query and dropped terms", result.Hint)
	}
}

func TestSearch_AutoRetryRespectsSources(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "tomcat-team-weak-password", Source: "team",
		Tags: "tomcat,弱口令", Description: "Tomcat team methodology",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	hit, err := svc.searchSecurityLite(ctx, SearchInput{Query: "tomcat 弱口令 怎么 打", Type: "skill"})
	if err != nil {
		t.Fatal(err)
	}
	if hit.Status != "matched" || hit.Resolution == nil || hit.Resolution.Mode != "focused_retry" {
		t.Fatalf("default auto retry = %#v, want focused_retry match", hit)
	}
	if hit.Items[0].Source != "team" {
		t.Fatalf("top source = %q, want team", hit.Items[0].Source)
	}
	if !strings.Contains(hit.Resolution.EffectiveQuery, "tomcat") ||
		!strings.Contains(hit.Resolution.EffectiveQuery, "弱口令") ||
		fmt.Sprint(hit.Resolution.DroppedTerms) != "[怎么 打]" {
		t.Fatalf("focused retry resolution = %#v, want tomcat/弱口令 with dropped prose terms", hit.Resolution)
	}

	builtinOnly, err := svc.searchSecurityLite(ctx, SearchInput{
		Query: "tomcat 弱口令 怎么 打", Type: "skill", Sources: []string{"builtin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if builtinOnly.Status != "no_match" || builtinOnly.Resolution != nil || len(builtinOnly.RetryQueries) != 0 {
		t.Fatalf("source-filtered fallback leaked results: %#v", builtinOnly)
	}
	if builtinOnly.FallbackAttempted {
		t.Fatalf("no_match reported fallback_attempted: %#v", builtinOnly)
	}
}

func TestSearch_AutoRetryPrefersCandidateThatKeepsRecognizedTopic(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "filler-only", Source: "builtin",
		Tags: "怎么,利用", Description: "怎么 利用", Body: "怎么 利用",
	}); err != nil {
		t.Fatal(err)
	}
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "sql-use", Source: "builtin",
		Tags: "sql注入,利用", Description: "sql注入 利用", Body: "sql注入 利用",
	}); err != nil {
		t.Fatal(err)
	}
	result, err := svc.searchSecurityLite(context.Background(), SearchInput{
		Query: "sql注入 怎么 利用", Type: "skill",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "matched" || result.Resolution == nil || result.Resolution.Mode != "focused_retry" {
		t.Fatalf("result = %#v, want focused retry match", result)
	}
	if !strings.Contains(result.Resolution.EffectiveQuery, "sql注入") {
		t.Fatalf("effective query = %q, dropped the recognized topic", result.Resolution.EffectiveQuery)
	}
	for _, term := range result.Resolution.DroppedTerms {
		if term == "sql注入" {
			t.Fatalf("dropped_terms = %v, must not drop the recognized topic", result.Resolution.DroppedTerms)
		}
	}
}

func TestSearch_AutoRetryDisabledOnLaterPages(t *testing.T) {
	svc := setupUnifiedTest(t)
	result, err := svc.searchSecurityLite(context.Background(), SearchInput{
		Query: "sql注入 怎么 利用", Type: "skill", Offset: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "no_match" || result.Total != 0 || result.Resolution != nil {
		t.Fatalf("later page attempted focused retry: %#v", result)
	}
	if result.FallbackAttempted || fmt.Sprint(result.AttemptedStrategies) != "[exact]" {
		t.Fatalf("later page fallback metadata = %#v", result)
	}
}

func TestLiteSearchPinyinNoMatchWithoutVerifiedRetryStaysNoMatch(t *testing.T) {
	svc := setupUnifiedTest(t)
	result, err := svc.searchSecurityLite(context.Background(), SearchInput{
		Query: "zzzznothing 天擎 qqqqnothing wwwwnothing yyyynothing",
		Type:  "vuln",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "no_match" || result.Resolution != nil || result.FallbackAttempted {
		t.Fatalf("result = %#v, want no_match with no fallback resolution", result)
	}
	if fmt.Sprint(result.AttemptedStrategies) != "[exact pinyin]" {
		t.Fatalf("attempted strategies = %v, want [exact pinyin]", result.AttemptedStrategies)
	}
}

func TestSearch_AutoRetryRecordsUsage(t *testing.T) {
	svc := setupUnifiedTest(t)
	collector := usage.NewCollector()
	svc.Usage = collector
	if _, err := svc.searchSecurityLite(context.Background(), SearchInput{Query: "sql注入 怎么 利用", Type: "skill"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.searchSecurityLite(context.Background(), SearchInput{Query: "sql注入 提权", Type: "skill"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.searchSecurityLite(context.Background(), SearchInput{Query: "zzzznothing 怎么 yyyynothing", Type: "skill"}); err != nil {
		t.Fatal(err)
	}
	metrics := collector.Snapshot().Search
	if metrics.AutoRetryTotal != 2 {
		t.Fatalf("auto_retry_total = %d, want 2", metrics.AutoRetryTotal)
	}
	if metrics.MatchedTotal != 2 || metrics.ZeroResultTotal != 1 {
		t.Fatalf("search totals = %#v, want matched=2 zero=1", metrics)
	}
}

func TestLiteSearchDefaultsAndLimitClamp(t *testing.T) {
	svc := setupUnifiedTest(t)
	for i := 0; i < 25; i++ {
		if err := search.InsertResource(svc.DB, search.Resource{
			Type: "skill", Name: fmt.Sprintf("limitmarker-%02d", i), Source: "builtin",
			Description: "limitmarker skill", Body: "limitmarker skill",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()

	result, err := svc.searchSecurityLite(ctx, SearchInput{Query: "limitmarker"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 25 || result.Limit != 20 || len(result.Items) != 20 {
		t.Fatalf("lite defaults = total:%d limit:%d items:%d, want 25/20/20", result.Total, result.Limit, len(result.Items))
	}
	clamped, err := svc.searchSecurityLite(ctx, SearchInput{Query: "limitmarker", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if clamped.Limit != 100 {
		t.Fatalf("clamped limit = %d, want 100", clamped.Limit)
	}
}

func TestLiteSearchSoftBudgetTrimsItemsAndPages(t *testing.T) {
	svc := setupUnifiedTest(t)
	for i := 0; i < 20; i++ {
		if err := search.InsertResource(svc.DB, search.Resource{
			Type: "skill", Name: fmt.Sprintf("budgetmarker-%02d", i), Source: "builtin",
			Description: "budgetmarker " + strings.Repeat("d", 6000),
			Body:        "budgetmarker skill",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	first, err := svc.searchSecurityLite(ctx, SearchInput{Query: "budgetmarker", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Truncated || len(first.Items) == 0 || len(first.Items) >= 20 {
		t.Fatalf("budget trim = truncated:%v items:%d, want partial page", first.Truncated, len(first.Items))
	}
	if first.NextOffset != first.Offset+len(first.Items) {
		t.Fatalf("next_offset = %d, want %d", first.NextOffset, first.Offset+len(first.Items))
	}
	if first.Total != 20 {
		t.Fatalf("total after trim = %d, want 20", first.Total)
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > liteResponseBudget {
		t.Fatalf("trimmed search size = %d, want <= %d", len(encoded), liteResponseBudget)
	}

	second, err := svc.searchSecurityLite(ctx, SearchInput{Query: "budgetmarker", Limit: 20, Offset: first.NextOffset})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range append(first.Items, second.Items...) {
		if seen[item.ID] {
			t.Fatalf("duplicate item across pages: %+v", item)
		}
		seen[item.ID] = true
	}
	if len(seen) != 20 {
		t.Fatalf("paged results covered %d items, want 20", len(seen))
	}
}

func TestLiteSearchHardCapReturnsActionableError(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "skill", Name: "hugeitemmarker", Source: "builtin",
		Description: strings.Repeat("h", 160_000), Body: "hugeitemmarker",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.searchSecurityLite(context.Background(), SearchInput{Query: "hugeitemmarker"})
	if err == nil {
		t.Fatal("expected hard cap error")
	}
	if !strings.Contains(err.Error(), "response too large") || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want response too large with limit guidance", err)
	}
}
