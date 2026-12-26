package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// liteResponseBudget is the soft response target for lite tools. List/array
// responses are trimmed at safe boundaries to fit it; unsplittable content is
// still allowed up to the global maxResponseBytes hard cap.
const liteResponseBudget = 96 * 1024

func serializedSize(v any) (int, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func fitFetchDetailBudget(result *FetchDetailResult, refOffset int) error {
	size, err := serializedSize(result)
	if err != nil {
		return err
	}
	for len(result.References) > 1 && size > liteResponseBudget {
		result.References = result.References[:len(result.References)-1]
		result.Truncated = true
		result.NextRefOffset = refOffset + len(result.References)
		size, err = serializedSize(result)
		if err != nil {
			return err
		}
	}
	if size > maxResponseBytes {
		return fmt.Errorf(
			"response too large (%dKB > %dKB limit); use depth=summary or ref_offset/ref_limit to narrow the request",
			size/1024, maxResponseBytes/1024,
		)
	}
	return nil
}

func fitFetchFileBudget(result *FetchFileResult) error {
	size, err := serializedSize(result)
	if err != nil {
		return err
	}
	if size <= liteResponseBudget {
		return nil
	}
	var lines []string
	if result.ReturnedLines > 0 {
		lines = strings.Split(result.Content, "\n")
	}
	for len(lines) > 1 && size > liteResponseBudget {
		lines = lines[:len(lines)-1]
		result.ReturnedLines = len(lines)
		result.Content = strings.Join(lines, "\n")
		result.Truncated = true
		result.NextOffset = result.Offset + len(lines)
		size, err = serializedSize(result)
		if err != nil {
			return err
		}
	}
	if result.Truncated && result.NextOffset == 0 {
		result.NextOffset = result.Offset + result.ReturnedLines
	}
	if size > maxResponseBytes {
		return fmt.Errorf(
			"response too large (%dKB > %dKB limit); use offset/limit or filter/pattern to narrow the request",
			size/1024, maxResponseBytes/1024,
		)
	}
	return nil
}

func fitFetchFilteredFileBudget(result *FetchFilteredFileResult) error {
	size, err := serializedSize(result)
	if err != nil {
		return err
	}
	if size <= liteResponseBudget {
		return nil
	}
	for len(result.Matches) > 1 && size > liteResponseBudget {
		result.Matches = result.Matches[:len(result.Matches)-1]
		result.ReturnedMatches = len(result.Matches)
		result.Truncated = true
		result.NextOffset = result.Offset + len(result.Matches)
		size, err = serializedSize(result)
		if err != nil {
			return err
		}
	}
	if result.Truncated && result.NextOffset == 0 {
		result.NextOffset = result.Offset + result.ReturnedMatches
	}
	if size > maxResponseBytes {
		return fmt.Errorf(
			"response too large (%dKB > %dKB limit); use offset/limit or filter/pattern to narrow the request",
			size/1024, maxResponseBytes/1024,
		)
	}
	return nil
}
