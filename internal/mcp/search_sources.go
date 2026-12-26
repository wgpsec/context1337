package mcp

import (
	"fmt"
	"strings"

	"github.com/wgpsec/context1337/internal/auth"
)

var allSearchSources = []string{"builtin", "team", "nuclei", "custom"}

func normalizeSearchSources(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		source := strings.ToLower(strings.TrimSpace(value))
		if source == "" {
			continue
		}
		valid := false
		for _, candidate := range allSearchSources {
			if source == candidate {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("invalid sources value %q: must be builtin|team|nuclei|custom", value)
		}
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	return out, nil
}

// effectiveSearchSources resolves explicit source filters against the API key's
// allowed sources. Explicit builtin matches only the builtin column; the auth
// layer's builtin grant expansion (which also permits nuclei) is an upper bound,
// not an implicit filter expansion. An empty effective set is returned as
// denyAll because search's empty Sources slice means "unrestricted".
func effectiveSearchSources(principal auth.Principal, requested, excluded []string) (sources []string, denyAll bool, err error) {
	requested, err = normalizeSearchSources(requested)
	if err != nil {
		return nil, false, err
	}
	excluded, err = normalizeSearchSources(excluded)
	if err != nil {
		return nil, false, err
	}

	principalSources := principal.Sources
	effective := make([]string, 0, len(allSearchSources))
	if len(requested) > 0 {
		if len(principalSources) > 0 {
			allowed := make(map[string]struct{}, len(principalSources))
			for _, source := range principalSources {
				allowed[source] = struct{}{}
			}
			for _, source := range requested {
				if _, ok := allowed[source]; ok {
					effective = append(effective, source)
				}
			}
		} else {
			effective = append(effective, requested...)
		}
	} else if len(principalSources) > 0 {
		effective = append(effective, principalSources...)
	} else if len(excluded) > 0 {
		effective = append(effective, allSearchSources...)
	} else {
		return nil, false, nil
	}

	if len(excluded) > 0 {
		excludedSet := make(map[string]struct{}, len(excluded))
		for _, source := range excluded {
			excludedSet[source] = struct{}{}
		}
		filtered := effective[:0]
		for _, source := range effective {
			if _, skip := excludedSet[source]; !skip {
				filtered = append(filtered, source)
			}
		}
		effective = filtered
	}
	if len(effective) == 0 {
		return nil, true, nil
	}
	return effective, false, nil
}
