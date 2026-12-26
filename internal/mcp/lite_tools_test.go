package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func connectMCPTestSession(t *testing.T, h http.Handler, toolModeHeader string) *gomcp.ClientSession {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if toolModeHeader != "" {
			r.Header.Set("X-Tool-Mode", toolModeHeader)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	client := gomcp.NewClient(&gomcp.Implementation{Name: "lite-tools-test", Version: "0.1"}, nil)
	session, err := client.Connect(ctx, &gomcp.StreamableClientTransport{Endpoint: server.URL}, nil)
	if err != nil {
		t.Fatalf("connect MCP client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func listedToolNames(t *testing.T, session *gomcp.ClientSession) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	names := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

func TestLiteToolsListIsSearchAndFetch(t *testing.T) {
	db := setupUnifiedTest(t).DB
	h := NewMCPServer(db, t.TempDir(), ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "")

	got := strings.Join(listedToolNames(t, session), ",")
	if want := "fetch_security,search_security"; got != want {
		t.Fatalf("lite tools = %q, want %q", got, want)
	}
}

func TestLiteSearchSchemaExposesSourceFiltersButNoDeferredLLMFields(t *testing.T) {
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
		if tool.Name != "search_security" {
			continue
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		schema := string(raw)
		for _, field := range []string{`"sources"`, `"exclude_sources"`} {
			if !strings.Contains(schema, field) {
				t.Fatalf("search schema missing %s: %s", field, schema)
			}
		}
		for _, field := range []string{`"synthesize"`, `"prompt"`} {
			if strings.Contains(schema, field) {
				t.Fatalf("deferred LLM field %s leaked into search schema: %s", field, schema)
			}
		}
		return
	}
	t.Fatal("search_security tool not listed")
}

func TestLiteToolsListOmitsLegacyLiteToolNames(t *testing.T) {
	db := setupUnifiedTest(t).DB
	h := NewMCPServer(db, t.TempDir(), ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, legacy := range []string{"get_security_detail", "read_security_file"} {
		result, err := session.CallTool(ctx, &gomcp.CallToolParams{
			Name:      legacy,
			Arguments: map[string]any{"id": "absec://builtin/skill/sql-injection"},
		})
		if err == nil && result != nil && !result.IsError {
			t.Fatalf("legacy lite tool %s still callable: %#v", legacy, result)
		}
	}
}

func TestFullToolsListIsUnchanged(t *testing.T) {
	db := setupUnifiedTest(t).DB
	h := NewMCPServer(db, t.TempDir(), ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "full")

	got := strings.Join(listedToolNames(t, session), ",")
	want := strings.Join([]string{
		"get_dict", "get_payload", "get_skill", "get_vuln",
		"list_dicts", "list_payloads", "list_skills", "list_vulns",
		"search_dicts", "search_payload", "search_skill", "search_vuln",
	}, ",")
	if got != want {
		t.Fatalf("full tools = %q, want %q", got, want)
	}
}

func TestLiteInstructionsPointAtFetchSecurity(t *testing.T) {
	db := setupUnifiedTest(t).DB
	h := NewMCPServer(db, t.TempDir(), ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "")
	if init := session.InitializeResult(); init == nil || !strings.Contains(init.Instructions, "fetch_security") {
		t.Fatalf("lite instructions do not mention fetch_security: %#v", init)
	}
}

func TestMCPFetchSecurityReturnsDetailAndFileContent(t *testing.T) {
	svc := setupUnifiedTest(t)
	writeFetchFixtureFiles(t, svc)
	h := NewMCPServer(svc.DB, svc.DataDir, ToolModeLite, 0)
	session := connectMCPTestSession(t, h, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	detailResult, err := session.CallTool(ctx, &gomcp.CallToolParams{
		Name:      "fetch_security",
		Arguments: map[string]any{"id": "absec://builtin/skill/sql-injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if detailResult.IsError {
		t.Fatalf("fetch skill returned error: %#v", detailResult.Content)
	}
	detailText, ok := detailResult.Content[0].(*gomcp.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *TextContent", detailResult.Content[0])
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(detailText.Text), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["id"] != "absec://builtin/skill/sql-injection" || detail["type"] != "skill" || detail["body"] == "" {
		t.Fatalf("detail = %#v", detail)
	}

	fileResult, err := session.CallTool(ctx, &gomcp.CallToolParams{
		Name:      "fetch_security",
		Arguments: map[string]any{"id": "absec://builtin/dict/Auth%2Fpassword%2FTop100.txt", "filter": "pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fileResult.IsError {
		t.Fatalf("fetch file returned error: %#v", fileResult.Content)
	}
	fileText, ok := fileResult.Content[0].(*gomcp.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *TextContent", fileResult.Content[0])
	}
	var file map[string]any
	if err := json.Unmarshal([]byte(fileText.Text), &file); err != nil {
		t.Fatal(err)
	}
	if file["type"] != "dict" || file["total_matches"].(float64) != 5 {
		t.Fatalf("file = %#v", file)
	}
}
