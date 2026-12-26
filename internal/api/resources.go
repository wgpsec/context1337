package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/wgpsec/context1337/internal/search"
)

func handleListResources(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireRead(w, r) {
			return
		}
		q := r.URL.Query()
		principal := principalOf(r)
		if !requireRequestedSource(w, r, q.Get("source")) {
			return
		}
		limit := 100
		if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 {
			limit = v
		}
		offset := 0
		if v, err := strconv.Atoi(q.Get("offset")); err == nil && v >= 0 {
			offset = v
		}

		if query := strings.TrimSpace(q.Get("q")); query != "" {
			visibility := search.VisibilityAll
			switch q.Get("enabled") {
			case "true":
				visibility = search.VisibilityEnabledOnly
			case "false":
				visibility = search.VisibilityDisabledOnly
			}
			results, total, fallback, err := search.SearchWithFallback(db, search.SearchQuery{
				Query: query, Type: q.Get("type"), Category: q.Get("category"), Source: q.Get("source"),
				Sources:    principal.Sources,
				Severity:   q.Get("severity"),
				Product:    q.Get("product"),
				Visibility: visibility, Offset: offset, Limit: limit,
			})
			if err != nil {
				http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
				return
			}
			items := make([]map[string]interface{}, 0, len(results))
			for _, result := range results {
				items = append(items, map[string]interface{}{
					"id": result.ID, "stable_id": search.StableID(result.Resource),
					"type": result.Type, "name": result.Name,
					"category": result.Category, "source": result.Source,
					"description": result.Description, "tags": result.Tags,
					"enabled": result.Enabled,
				})
			}
			payload := map[string]interface{}{
				"search_version": search.SearchContractVersion,
				"total":          total, "items": items, "query_applied": true,
			}
			if fallback.Used {
				mappings := make([]map[string]string, 0, len(fallback.Transliterations))
				for _, mapping := range fallback.Transliterations {
					mappings = append(mappings, map[string]string{"from": mapping.From, "to": mapping.To})
				}
				payload["resolution"] = map[string]interface{}{
					"mode":             "transliterated",
					"original_query":   query,
					"effective_query":  fallback.Query,
					"transliterations": mappings,
					"reason":           "chinese_context_transliteration",
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(payload)
			return
		}

		where := []string{}
		args := []interface{}{}

		if v := q.Get("type"); v != "" {
			where = append(where, "type = ?")
			args = append(args, v)
		}
		if v := q.Get("category"); v != "" {
			where = append(where, "category = ?")
			args = append(args, v)
		}
		for _, filter := range []struct{ param, column string }{
			{"origin", "origin"},
			{"format", "format"},
			{"vuln_type", "vuln_type"},
			{"target_domain", "target_domain"},
		} {
			if v := strings.TrimSpace(q.Get(filter.param)); v != "" {
				where = append(where, filter.column+" = ?")
				args = append(args, v)
			}
		}
		if v := q.Get("source"); v != "" {
			where = append(where, "source = ?")
			args = append(args, v)
		}
		if v := search.NormalizeSeverity(q.Get("severity")); v != "" {
			where = append(where, "UPPER(json_extract(metadata, '$.severity')) = ?")
			args = append(args, v)
		}
		if v := search.NormalizeProduct(q.Get("product")); v != "" {
			where = append(where, search.ProductMatchExpression("json_extract(metadata, '$.product')"))
			args = append(args, v, v)
		}
		where, args = appendSourceAllowlist(where, args, "source", principal)
		switch q.Get("enabled") {
		case "true":
			where = append(where, "enabled = 1")
		case "false":
			where = append(where, "enabled = 0")
		}

		whereClause := ""
		if len(where) > 0 {
			whereClause = " WHERE " + strings.Join(where, " AND ")
		}

		// A failed count leaves total at 0; the listing still returns, so a
		// transient error downgrades to a wrong total rather than no response.
		var total int
		_ = db.QueryRow("SELECT count(*) FROM resources"+whereClause, args...).Scan(&total)

		rows, err := db.Query("SELECT id, type, name, COALESCE(category,''), source, COALESCE(description,''), COALESCE(tags,''), COALESCE(origin,''), COALESCE(format,''), COALESCE(vuln_type,''), COALESCE(target_domain,''), enabled FROM resources"+whereClause+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
		if err != nil {
			http.Error(w, `{"error":"query failed"}`, 500)
			return
		}
		defer rows.Close()

		items := []map[string]interface{}{}
		for rows.Next() {
			var id, enabled int
			var typ, name, category, source, description, tags, origin, format, vulnType, targetDomain string
			if err := rows.Scan(&id, &typ, &name, &category, &source, &description, &tags, &origin, &format, &vulnType, &targetDomain, &enabled); err != nil {
				continue
			}
			items = append(items, map[string]interface{}{
				"id":        id,
				"stable_id": search.StableID(search.Resource{Source: source, Type: typ, Name: name}),
				"type":      typ, "name": name, "category": category,
				"source": source, "description": description, "tags": tags, "enabled": enabled == 1,
				"origin": origin, "format": format, "vuln_type": vulnType, "target_domain": targetDomain,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"total": total, "items": items})
	}
}

func handleGetResource(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireRead(w, r) {
			return
		}
		id := r.PathValue("id")
		var (
			itemID, enabled                                                int
			typ, name, category, source, description, tags, body, metadata string
			origin, format, vulnType, targetDomain                         string
		)
		err := db.QueryRow(
			"SELECT id, type, COALESCE(name,''), COALESCE(category,''), COALESCE(source,''), COALESCE(description,''), COALESCE(tags,''), COALESCE(body,''), COALESCE(metadata,''), COALESCE(origin,''), COALESCE(format,''), COALESCE(vuln_type,''), COALESCE(target_domain,''), enabled FROM resources WHERE id = ?",
			id,
		).Scan(&itemID, &typ, &name, &category, &source, &description, &tags, &body, &metadata, &origin, &format, &vulnType, &targetDomain, &enabled)
		if err != nil || !principalOf(r).AllowsSource(source) {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":        itemID,
			"stable_id": search.StableID(search.Resource{Source: source, Type: typ, Name: name}),
			"type":      typ, "name": name, "category": category,
			"source": source, "description": description, "tags": tags,
			"body": body, "metadata": metadata, "enabled": enabled == 1,
			"origin": origin, "format": format, "vuln_type": vulnType, "target_domain": targetDomain,
		})
	}
}

func handleToggleResource(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireWrite(w, r) {
			return
		}
		id := r.PathValue("id")
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid body"}`, 400)
			return
		}
		var source string
		if err := db.QueryRow("SELECT source FROM resources WHERE id = ?", id).Scan(&source); err != nil {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		if !principalOf(r).AllowsToggle(source) {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		val := 0
		if body.Enabled {
			val = 1
		}
		// See handleBatchToggle: Exec yields a nil Result on failure, so the
		// error has to be checked before RowsAffected is called.
		res, err := db.Exec("UPDATE resources SET enabled = ? WHERE id = ?", val, id)
		if err != nil {
			http.Error(w, `{"error":"update failed"}`, http.StatusInternalServerError)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			http.Error(w, `{"error":"update failed"}`, http.StatusInternalServerError)
			return
		}
		if n == 0 {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		// The toggle already succeeded; a failed read-back just yields empty
		// name/type in the response rather than discarding the update.
		var name, typ string
		_ = db.QueryRow("SELECT name, type FROM resources WHERE id = ?", id).Scan(&name, &typ)
		w.Header().Set("Content-Type", "application/json")
		idInt, _ := strconv.Atoi(id)
		json.NewEncoder(w).Encode(map[string]interface{}{"id": idInt, "name": name, "type": typ, "enabled": body.Enabled})
	}
}

func handleBatchToggle(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireWrite(w, r) {
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
			Filter  struct {
				Type     string `json:"type"`
				Category string `json:"category"`
				Source   string `json:"source"`
			} `json:"filter"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid body"}`, 400)
			return
		}
		where := []string{}
		args := []interface{}{}
		val := 0
		if body.Enabled {
			val = 1
		}
		args = append(args, val)
		if body.Filter.Type != "" {
			where = append(where, "type = ?")
			args = append(args, body.Filter.Type)
		}
		if body.Filter.Category != "" {
			where = append(where, "category = ?")
			args = append(args, body.Filter.Category)
		}
		if body.Filter.Source != "" {
			if !requireRequestedSource(w, r, body.Filter.Source) {
				return
			}
			where = append(where, "source = ?")
			args = append(args, body.Filter.Source)
		}
		if len(where) == 0 {
			http.Error(w, `{"error":"filter requires at least one condition"}`, 400)
			return
		}
		where, args = appendSourceAllowlist(where, args, "source", principalOf(r))
		query := "UPDATE resources SET enabled = ? WHERE " + strings.Join(where, " AND ")
		// Exec returns a nil Result when it fails, so RowsAffected must not be
		// reached before the error is checked. A SQLITE_BUSY here used to panic.
		res, err := db.Exec(query, args...)
		if err != nil {
			http.Error(w, `{"error":"update failed"}`, http.StatusInternalServerError)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			http.Error(w, `{"error":"update failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"affected": n})
	}
}

func handleCreateResource(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireCustomWrite(w, r) {
			return
		}
		var body struct {
			Type        string `json:"type"`
			Name        string `json:"name"`
			Category    string `json:"category"`
			Tags        string `json:"tags"`
			Description string `json:"description"`
			Body        string `json:"body"`
			Metadata    string `json:"metadata"`
			Format      string `json:"format"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid body"}`, 400)
			return
		}
		validTypes := map[string]bool{"skill": true, "vuln": true, "payload": true, "dict": true}
		if !validTypes[body.Type] {
			http.Error(w, `{"error":"type must be skill|vuln|payload|dict"}`, 400)
			return
		}
		if body.Name == "" {
			http.Error(w, `{"error":"name is required"}`, 400)
			return
		}
		format := strings.TrimSpace(body.Format)
		switch format {
		case "markdown", "nuclei-yaml":
		case "":
			format = "unknown"
		default:
			http.Error(w, `{"error":"format must be markdown|nuclei-yaml|unknown"}`, 400)
			return
		}
		res, err := db.Exec(
			"INSERT INTO resources (type, name, category, tags, description, body, metadata, source, file_path, origin, format) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
			body.Type, body.Name, body.Category, body.Tags, body.Description, body.Body, body.Metadata, "custom", "", "platform", format,
		)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				http.Error(w, `{"error":"conflict"}`, http.StatusConflict)
				return
			}
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), 500)
			return
		}
		id, _ := res.LastInsertId()
		if err := search.IndexFTS(db, id, body.Name, body.Description, body.Tags, body.Category, body.Body); err != nil {
			log.Printf("index new resource %s/%s (%d): %v", body.Type, body.Name, id, err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]interface{}{"id": id, "name": body.Name, "type": body.Type})
	}
}

func handleUpdateResource(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireWrite(w, r) {
			return
		}
		id := r.PathValue("id")
		var source string
		err := db.QueryRow("SELECT source FROM resources WHERE id = ?", id).Scan(&source)
		if err != nil {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		if source != "custom" {
			http.Error(w, `{"error":"only custom resources can be updated"}`, http.StatusForbidden)
			return
		}
		if !requireCustomWrite(w, r) {
			return
		}
		var body struct {
			Name        *string `json:"name"`
			Category    *string `json:"category"`
			Tags        *string `json:"tags"`
			Description *string `json:"description"`
			Body        *string `json:"body"`
			Metadata    *string `json:"metadata"`
			Format      *string `json:"format"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid body"}`, 400)
			return
		}
		sets := []string{"updated_at = datetime('now')"}
		args := []interface{}{}
		if body.Name != nil {
			sets = append(sets, "name = ?")
			args = append(args, *body.Name)
		}
		if body.Category != nil {
			sets = append(sets, "category = ?")
			args = append(args, *body.Category)
		}
		if body.Tags != nil {
			sets = append(sets, "tags = ?")
			args = append(args, *body.Tags)
		}
		if body.Description != nil {
			sets = append(sets, "description = ?")
			args = append(args, *body.Description)
		}
		if body.Body != nil {
			sets = append(sets, "body = ?")
			args = append(args, *body.Body)
		}
		if body.Metadata != nil {
			sets = append(sets, "metadata = ?")
			args = append(args, *body.Metadata)
		}
		if body.Format != nil {
			format := strings.TrimSpace(*body.Format)
			if format == "" {
				format = "unknown"
			}
			if format != "markdown" && format != "nuclei-yaml" && format != "unknown" {
				http.Error(w, `{"error":"format must be markdown|nuclei-yaml|unknown"}`, 400)
				return
			}
			sets = append(sets, "format = ?")
			args = append(args, format)
		}
		args = append(args, id)
		// The ignored errors here are the tracked P2-5 finding: the handler
		// reports {"ok":true} whether or not the write, the read-back, or the
		// re-index succeeded, and an UPDATE that lands while IndexFTS fails
		// leaves the row unsearchable by its new keywords. Fixing that changes
		// the response contract, so it awaits a decision; the explicit ignores
		// keep the intent visible to errcheck instead of hiding it.
		_, _ = db.Exec("UPDATE resources SET "+strings.Join(sets, ", ")+" WHERE id = ?", args...)

		// Re-index FTS from the updated row so search reflects new content.
		var rName, rDesc, rTags, rCat, rBody string
		_ = db.QueryRow("SELECT COALESCE(name,''), COALESCE(description,''), COALESCE(tags,''), COALESCE(category,''), COALESCE(body,'') FROM resources WHERE id = ?", id).
			Scan(&rName, &rDesc, &rTags, &rCat, &rBody)
		idInt, _ := strconv.Atoi(id)
		if err := search.IndexFTS(db, int64(idInt), rName, rDesc, rTags, rCat, rBody); err != nil {
			log.Printf("reindex updated resource %s: %v", id, err)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"id": idInt, "ok": true})
	}
}

func handleDeleteResource(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireWrite(w, r) {
			return
		}
		id := r.PathValue("id")
		var source string
		err := db.QueryRow("SELECT source FROM resources WHERE id = ?", id).Scan(&source)
		if err != nil {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		if source != "custom" {
			http.Error(w, `{"error":"only custom resources can be deleted"}`, http.StatusForbidden)
			return
		}
		if !requireCustomWrite(w, r) {
			return
		}
		// Same as handleUpdateResource: both statements answer {"ok":true}
		// unconditionally. An orphaned FTS row is harmless for reads because
		// every query joins back to resources, but the row would linger.
		_, _ = db.Exec("DELETE FROM resources WHERE id = ?", id)
		idInt, _ := strconv.Atoi(id)
		_, _ = db.Exec("DELETE FROM resources_fts WHERE rowid = ?", idInt)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
	}
}
