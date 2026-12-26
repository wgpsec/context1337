package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wgpsec/context1337/internal/auth"
	"github.com/wgpsec/context1337/internal/search"
)

func writeFetchFixtureFiles(t *testing.T, svc *Service) {
	t.Helper()
	dictDir := filepath.Join(svc.DataDir, "Dic", "Auth", "password")
	if err := os.MkdirAll(dictDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dictDir, "Top100.txt"), []byte("pass1\npass2\npass3\npass4\npass5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	payloadDir := filepath.Join(svc.DataDir, "Payload", "XSS")
	if err := os.MkdirAll(payloadDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payloadDir, "events.txt"), []byte("<img onerror>\n<svg onload>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFetch_RequiresStableID(t *testing.T) {
	svc := setupUnifiedTest(t)
	_, err := svc.Fetch(context.Background(), FetchInput{})
	if err == nil || !strings.Contains(err.Error(), "id is required") {
		t.Fatalf("err = %v, want id required", err)
	}
	_, err = svc.Fetch(context.Background(), FetchInput{ID: "not-a-stable-id"})
	if err == nil {
		t.Fatal("expected invalid id error")
	}
}

func TestFetch_RoutesSkillAndVulnByID(t *testing.T) {
	svc := setupUnifiedTest(t)
	ctx := context.Background()

	skillAny, err := svc.Fetch(ctx, FetchInput{ID: "absec://builtin/skill/sql-injection"})
	if err != nil {
		t.Fatal(err)
	}
	skill, ok := skillAny.(*FetchDetailResult)
	if !ok {
		t.Fatalf("skill result type = %T, want *FetchDetailResult", skillAny)
	}
	if skill.ID != "absec://builtin/skill/sql-injection" || skill.Name != "sql-injection" || skill.Body == "" {
		t.Fatalf("skill result = %+v", skill)
	}

	vulnAny, err := svc.Fetch(ctx, FetchInput{
		ID:    "absec://builtin/vuln/CVE-2021-44228",
		Depth: "full",
	})
	if err != nil {
		t.Fatal(err)
	}
	vuln, ok := vulnAny.(*FetchDetailResult)
	if !ok {
		t.Fatalf("vuln result type = %T, want *FetchDetailResult", vulnAny)
	}
	if vuln.Type != "vuln" || vuln.Body == "" || vuln.Severity != "CRITICAL" {
		t.Fatalf("vuln result = %+v", vuln)
	}
}

func TestFetch_SkillReferencePagination(t *testing.T) {
	svc := setupUnifiedTest(t)
	id := addSkillWithReferences(t, svc, "ref-skill", 5)

	anyResult, err := svc.Fetch(context.Background(), FetchInput{
		ID: id, Depth: "full", RefOffset: 2, RefLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := anyResult.(*FetchDetailResult)
	if result.RefTotal != 5 || len(result.References) != 2 {
		t.Fatalf("ref_total = %d, refs = %d, want 5 and 2", result.RefTotal, len(result.References))
	}
	if result.References[0].Name != "ref-02.md" {
		t.Fatalf("first ref = %q, want ref-02.md", result.References[0].Name)
	}
}

func TestFetch_DictPaginationDefaultsAndClamp(t *testing.T) {
	svc := setupUnifiedTest(t)
	writeFetchFixtureFiles(t, svc)
	ctx := context.Background()

	anyResult, err := svc.Fetch(ctx, FetchInput{ID: "absec://builtin/dict/Auth%2Fpassword%2FTop100.txt", Limit: 2, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	result := anyResult.(*FetchFileResult)
	if result.TotalLines != 5 || result.ReturnedLines != 2 || result.Offset != 1 || result.Limit != 2 {
		t.Fatalf("file pagination = %+v", result)
	}
	if result.Content != "pass2\npass3" {
		t.Fatalf("content = %q, want pass2/pass3", result.Content)
	}
	if result.Truncated {
		t.Fatal("small file was marked truncated")
	}

	// Default limit for fetch_security is 300 lines, not the legacy 200.
	lines := make([]string, 0, 350)
	for i := 0; i < 350; i++ {
		lines = append(lines, "line")
	}
	dictDir := filepath.Join(svc.DataDir, "Dic", "Big")
	if err := os.MkdirAll(dictDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dictDir, "words.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','Big/words.txt','builtin','','Big words','Big words')`); err != nil {
		t.Fatal(err)
	}
	anyResult, err = svc.Fetch(ctx, FetchInput{ID: "absec://builtin/dict/Big%2Fwords.txt"})
	if err != nil {
		t.Fatal(err)
	}
	big := anyResult.(*FetchFileResult)
	if big.TotalLines != 350 || big.ReturnedLines != 300 || big.Limit != 300 {
		t.Fatalf("big file defaults = %+v, want total 350 returned 300 limit 300", big)
	}
	if big.NextOffset != 300 {
		t.Fatalf("next_offset = %d, want 300", big.NextOffset)
	}
	anyResult, err = svc.Fetch(ctx, FetchInput{ID: "absec://builtin/dict/Big%2Fwords.txt", Limit: 100000})
	if err != nil {
		t.Fatal(err)
	}
	if got := anyResult.(*FetchFileResult).Limit; got != 1000 {
		t.Fatalf("clamped limit = %d, want 1000", got)
	}
}

func TestFetch_DictFilterAndPattern(t *testing.T) {
	svc := setupUnifiedTest(t)
	ctx := context.Background()
	dictDir := filepath.Join(svc.DataDir, "Dic", "Filter")
	if err := os.MkdirAll(dictDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "admin\nroot\nAdmin123\npassword\nROOTpass\n"
	if err := os.WriteFile(filepath.Join(dictDir, "words.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','Filter/words.txt','builtin','','Filter words','Filter words')`); err != nil {
		t.Fatal(err)
	}
	id := "absec://builtin/dict/Filter%2Fwords.txt"

	anyResult, err := svc.Fetch(ctx, FetchInput{ID: id, Filter: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	filtered, ok := anyResult.(*FetchFilteredFileResult)
	if !ok {
		t.Fatalf("filtered result type = %T, want *FetchFilteredFileResult", anyResult)
	}
	if filtered.TotalLines != 5 || filtered.TotalMatches != 2 || filtered.ReturnedMatches != 2 {
		t.Fatalf("filter totals = %+v", filtered)
	}
	if filtered.Matches[0].Line != 1 || filtered.Matches[1].Line != 3 {
		t.Fatalf("filter matches = %+v, want lines 1 and 3", filtered.Matches)
	}

	anyResult, err = svc.Fetch(ctx, FetchInput{ID: id, Pattern: "^root", Offset: 1, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	patterned := anyResult.(*FetchFilteredFileResult)
	if patterned.TotalMatches != 1 || patterned.ReturnedMatches != 0 || len(patterned.Matches) != 0 {
		t.Fatalf("pattern pagination = %+v, want total 1 offset beyond end", patterned)
	}
}

func TestFetch_FilterPatternMutualExclusionAndInvalidPattern(t *testing.T) {
	svc := setupUnifiedTest(t)
	writeFetchFixtureFiles(t, svc)
	id := "absec://builtin/dict/Auth%2Fpassword%2FTop100.txt"

	_, err := svc.Fetch(context.Background(), FetchInput{ID: id, Filter: "pass", Pattern: "pass"})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v, want mutually exclusive error", err)
	}
	_, err = svc.Fetch(context.Background(), FetchInput{ID: id, Pattern: "("})
	if err == nil || !strings.Contains(err.Error(), "pattern") {
		t.Fatalf("err = %v, want invalid pattern error", err)
	}
}

func TestFetch_RejectsParamsForResourceType(t *testing.T) {
	svc := setupUnifiedTest(t)
	writeFetchFixtureFiles(t, svc)

	for _, tc := range []struct {
		name string
		in   FetchInput
	}{
		{"skill filter", FetchInput{ID: "absec://builtin/skill/sql-injection", Filter: "x"}},
		{"skill offset", FetchInput{ID: "absec://builtin/skill/sql-injection", Offset: 1}},
		{"vuln pattern", FetchInput{ID: "absec://builtin/vuln/CVE-2021-44228", Pattern: "x"}},
		{"dict depth", FetchInput{ID: "absec://builtin/dict/Auth%2Fpassword%2FTop100.txt", Depth: "full"}},
		{"dict ref_offset", FetchInput{ID: "absec://builtin/dict/Auth%2Fpassword%2FTop100.txt", RefOffset: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Fetch(context.Background(), tc.in)
			if err == nil {
				t.Fatalf("expected error for %+v", tc.in)
			}
		})
	}
}

func TestFetch_UnauthorizedSourceIsNotFound(t *testing.T) {
	svc := setupUnifiedTest(t)
	if err := os.MkdirAll(filepath.Join(svc.DataDir, "team", "Dic"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','Auth/password/Top100.txt','team','','Team password list','Team password list')`); err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithPrincipal(context.Background(), auth.NewPrincipal("pub", auth.AccessRead, []string{auth.SourceBuiltin}))
	_, err := svc.Fetch(ctx, FetchInput{ID: "absec://team/dict/Auth%2Fpassword%2FTop100.txt"})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v, want not found", err)
	}
}

func TestFetch_CustomDictAndPayloadReadFromBody(t *testing.T) {
	svc := setupUnifiedTest(t)
	ctx := context.Background()
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "dict", Name: "custom-dict-test", Source: "custom",
		Description: "custom dict body", Body: "alpha\nbeta\ngamma\n",
	}); err != nil {
		t.Fatal(err)
	}
	if err := search.InsertResource(svc.DB, search.Resource{
		Type: "payload", Name: "custom-payload-test", Source: "custom",
		Description: "custom payload body", Body: "one\ntwo\n",
	}); err != nil {
		t.Fatal(err)
	}

	anyDict, err := svc.Fetch(ctx, FetchInput{ID: "absec://custom/dict/custom-dict-test"})
	if err != nil {
		t.Fatal(err)
	}
	dict := anyDict.(*FetchFileResult)
	if dict.Type != "dict" || dict.TotalLines != 3 || dict.ReturnedLines != 3 || dict.Content != "alpha\nbeta\ngamma" {
		t.Fatalf("custom dict = %+v, want 3 body lines", dict)
	}
	anyPage, err := svc.Fetch(ctx, FetchInput{ID: "absec://custom/dict/custom-dict-test", Offset: 1, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	page := anyPage.(*FetchFileResult)
	if page.Offset != 1 || page.Limit != 1 || page.ReturnedLines != 1 || page.Content != "beta" {
		t.Fatalf("custom dict page = %+v, want beta", page)
	}
	anyFiltered, err := svc.Fetch(ctx, FetchInput{ID: "absec://custom/dict/custom-dict-test", Pattern: "^b"})
	if err != nil {
		t.Fatal(err)
	}
	filtered := anyFiltered.(*FetchFilteredFileResult)
	if filtered.TotalMatches != 1 || filtered.ReturnedMatches != 1 || filtered.Matches[0].Line != 2 || filtered.Matches[0].Content != "beta" {
		t.Fatalf("custom dict filtered = %+v, want line 2 beta", filtered)
	}

	anyPayload, err := svc.Fetch(ctx, FetchInput{ID: "absec://custom/payload/custom-payload-test", Filter: "TWO"})
	if err != nil {
		t.Fatal(err)
	}
	payload := anyPayload.(*FetchFilteredFileResult)
	if payload.Type != "payload" || payload.TotalLines != 2 || payload.TotalMatches != 1 || payload.Matches[0].Line != 2 {
		t.Fatalf("custom payload = %+v, want case-insensitive line 2 match", payload)
	}
}

func TestFetch_FileSoftBudgetTrimsAndPages(t *testing.T) {
	svc := setupUnifiedTest(t)
	ctx := context.Background()
	dir := filepath.Join(svc.DataDir, "Dic", "Budget")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		lines = append(lines, strings.Repeat("a", 2000))
	}
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','Budget/big.txt','builtin','','Budget lines','Budget lines')`); err != nil {
		t.Fatal(err)
	}
	id := "absec://builtin/dict/Budget%2Fbig.txt"

	anyResult, err := svc.Fetch(ctx, FetchInput{ID: id, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	first := anyResult.(*FetchFileResult)
	if !first.Truncated {
		t.Fatalf("large file result was not truncated: returned=%d", first.ReturnedLines)
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > liteResponseBudget {
		t.Fatalf("first page size = %d, want <= %d", len(encoded), liteResponseBudget)
	}
	if first.ReturnedLines >= 100 || first.NextOffset != first.ReturnedLines {
		t.Fatalf("first page returned=%d next=%d, want a partial page with next offset", first.ReturnedLines, first.NextOffset)
	}

	anyNext, err := svc.Fetch(ctx, FetchInput{ID: id, Limit: 100, Offset: first.NextOffset})
	if err != nil {
		t.Fatal(err)
	}
	next := anyNext.(*FetchFileResult)
	if next.Offset != first.NextOffset || next.ReturnedLines == 0 {
		t.Fatalf("second page = %+v, want offset %d with lines", next, first.NextOffset)
	}
	encodedNext, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	if len(encodedNext) > liteResponseBudget {
		t.Fatalf("second page size = %d, want <= %d", len(encodedNext), liteResponseBudget)
	}
}

func TestFetch_SkillSoftBudgetTrimsReferences(t *testing.T) {
	svc := setupUnifiedTest(t)
	id := addSkillWithReferences(t, svc, "big-ref-skill", 0)
	skillDir := filepath.Join(svc.DataDir, "skills", "big-ref-skill", "references")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(skillDir, fmt.Sprintf("ref-%02d.md", i)), []byte(strings.Repeat("r", 25_000)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	anyResult, err := svc.Fetch(context.Background(), FetchInput{ID: id, Depth: "full", RefLimit: 5})
	if err != nil {
		t.Fatal(err)
	}
	first := anyResult.(*FetchDetailResult)
	if !first.Truncated || len(first.References) == 0 || first.NextRefOffset != len(first.References) {
		t.Fatalf("first ref page = truncated:%v refs:%d next:%d", first.Truncated, len(first.References), first.NextRefOffset)
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > liteResponseBudget {
		t.Fatalf("first ref page size = %d, want <= %d", len(encoded), liteResponseBudget)
	}
	if first.RefTotal != 5 {
		t.Fatalf("ref_total = %d, want 5", first.RefTotal)
	}
	anyNext, err := svc.Fetch(context.Background(), FetchInput{ID: id, Depth: "full", RefOffset: first.NextRefOffset, RefLimit: 5})
	if err != nil {
		t.Fatal(err)
	}
	next := anyNext.(*FetchDetailResult)
	if len(next.References)+len(first.References) != 5 {
		t.Fatalf("paging lost references: first=%d next=%d", len(first.References), len(next.References))
	}
}

func TestFetch_FileHardCapReturnsActionableError(t *testing.T) {
	svc := setupUnifiedTest(t)
	dir := filepath.Join(svc.DataDir, "Dic", "Huge")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "one-line.txt"), []byte(strings.Repeat("x", 160_000)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','Huge/one-line.txt','builtin','','Huge line','Huge line')`); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Fetch(context.Background(), FetchInput{ID: "absec://builtin/dict/Huge%2Fone-line.txt"})
	if err == nil {
		t.Fatal("expected hard cap error")
	}
	if !strings.Contains(err.Error(), "response too large") {
		t.Fatalf("err = %v, want response too large", err)
	}
	if !strings.Contains(err.Error(), "filter") && !strings.Contains(err.Error(), "offset") {
		t.Fatalf("err = %v, want file pagination/filter guidance", err)
	}
}

func TestFetch_FilteredFileSoftBudgetTrimsMatches(t *testing.T) {
	svc := setupUnifiedTest(t)
	ctx := context.Background()
	dir := filepath.Join(svc.DataDir, "Dic", "FilterBudget")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 0, 80)
	for i := 0; i < 80; i++ {
		lines = append(lines, "match-"+strings.Repeat("m", 2000))
	}
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DB.Exec(`INSERT INTO resources (type,name,source,file_path,description,body)
		VALUES ('dict','FilterBudget/big.txt','builtin','','Filter budget lines','Filter budget lines')`); err != nil {
		t.Fatal(err)
	}
	id := "absec://builtin/dict/FilterBudget%2Fbig.txt"
	anyResult, err := svc.Fetch(ctx, FetchInput{ID: id, Filter: "match", Limit: 80})
	if err != nil {
		t.Fatal(err)
	}
	filtered := anyResult.(*FetchFilteredFileResult)
	if !filtered.Truncated || filtered.TotalMatches != 80 || filtered.ReturnedMatches >= 80 {
		t.Fatalf("filtered budget result = %+v, want truncated partial page", filtered)
	}
	if filtered.NextOffset != filtered.ReturnedMatches {
		t.Fatalf("next_offset = %d, want %d", filtered.NextOffset, filtered.ReturnedMatches)
	}
	encoded, err := json.Marshal(filtered)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > liteResponseBudget {
		t.Fatalf("filtered page size = %d, want <= %d", len(encoded), liteResponseBudget)
	}
}

func TestFetch_SkillHardCapReturnsActionableError(t *testing.T) {
	svc := setupUnifiedTest(t)
	id := addSkillWithReferences(t, svc, "huge-skill", 0)
	skillFile := filepath.Join(svc.DataDir, "skills", "huge-skill", "SKILL.md")
	if err := os.WriteFile(skillFile, []byte("# huge\n\n"+strings.Repeat("y", 160_000)), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Fetch(context.Background(), FetchInput{ID: id})
	if err == nil {
		t.Fatal("expected hard cap error")
	}
	if !strings.Contains(err.Error(), "response too large") {
		t.Fatalf("err = %v, want response too large", err)
	}
	if !strings.Contains(err.Error(), "depth") && !strings.Contains(err.Error(), "ref_offset") {
		t.Fatalf("err = %v, want skill narrowing guidance", err)
	}
}

func TestFetchDoNotExposeLLMFieldsInSchema(t *testing.T) {
	db := setupUnifiedTest(t).DB
	h := NewMCPServer(db, t.TempDir(), ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range result.Tools {
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"prompt"`) || strings.Contains(string(raw), `"synthesize"`) {
			t.Fatalf("deferred LLM field leaked into %s schema: %s", tool.Name, raw)
		}
	}
}
