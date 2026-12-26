package mcp

import (
	"context"
	"fmt"
)

const (
	liteSearchDefaultLimit = 20
	liteSearchMaxLimit     = 100
)

// searchSecurityLite applies the lite tool's compact defaults and response
// budget without changing full-mode adapters or direct Service.Search callers.
func (s *Service) searchSecurityLite(ctx context.Context, in SearchInput) (*SearchResult, error) {
	if in.Limit <= 0 {
		in.Limit = liteSearchDefaultLimit
	}
	if in.Limit > liteSearchMaxLimit {
		in.Limit = liteSearchMaxLimit
	}
	out, err := s.search(ctx, in, true)
	if err != nil {
		return nil, err
	}
	if err := fitSearchBudget(out); err != nil {
		return nil, err
	}
	return out, nil
}

func fitSearchBudget(result *SearchResult) error {
	size, err := serializedSize(result)
	if err != nil {
		return err
	}
	for len(result.Items) > 1 && size > liteResponseBudget {
		result.Items = result.Items[:len(result.Items)-1]
		result.Truncated = true
		result.NextOffset = result.Offset + len(result.Items)
		size, err = serializedSize(result)
		if err != nil {
			return err
		}
	}
	if size > maxResponseBytes {
		return fmt.Errorf(
			"response too large (%dKB > %dKB limit); use a smaller limit or narrower query",
			size/1024, maxResponseBytes/1024,
		)
	}
	return nil
}
