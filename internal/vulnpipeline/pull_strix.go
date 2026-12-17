package vulnpipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/writer/cerebro/internal/sourcehttp/vulnfetch"
)

const (
	strixDetailWorkers = 4
	// maxStrixDetailBytes keeps a fully enriched list page under
	// MaxPayloadBytes, which ingest enforces on every page.
	maxStrixDetailBytes = 256 << 10
	maxStrixIDBytes     = 256
)

type strixDetailOutcome int

const (
	strixDetailSkipped strixDetailOutcome = iota
	strixDetailMerged
	strixDetailMissing
	strixDetailUnreadable
)

// strixDetailStats counts findings whose detail could not be merged during
// one run. Those findings are still ingested from their list fields.
type strixDetailStats struct {
	missing    int
	unreadable int
	oversized  int
}

func (s strixDetailStats) problems() []string {
	problems := []string{}
	if s.missing > 0 {
		problems = append(problems, fmt.Sprintf("strix returned no detail for %d finding(s); their list fields were ingested", s.missing))
	}
	if s.unreadable > 0 {
		problems = append(problems, fmt.Sprintf("strix detail for %d finding(s) was too large or not a JSON object; their list fields were ingested", s.unreadable))
	}
	if s.oversized > 0 {
		problems = append(problems, fmt.Sprintf("%d strix page(s) exceeded the payload limit with detail merged; their list fields were ingested", s.oversized))
	}
	if len(problems) == 0 {
		return nil
	}
	return problems
}

// mergeStrixDetails fetches the detail record of every finding on a list page,
// at most strixDetailWorkers at a time, and returns the page with each item
// overlaid by its detail. It returns nil when the page should be ingested as
// fetched. A finding without a detail record keeps its list fields; any other
// failed detail request fails the page.
func mergeStrixDetails(ctx context.Context, client *vulnfetch.Fetcher, baseURL string, token string, body []byte, stats *strixDetailStats) ([]byte, error) {
	root, items := strixPageItems(body)
	if len(items) == 0 {
		return nil, nil
	}
	details := make([]map[string]any, len(items))
	outcomes := make([]strixDetailOutcome, len(items))
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(strixDetailWorkers)
	for index, value := range items {
		id, ok := strixDetailID(value)
		if !ok {
			continue
		}
		if groupCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			detail, outcome, err := fetchStrixDetail(groupCtx, client, baseURL+"/vulnerabilities/"+url.PathEscape(id), id, token)
			details[index], outcomes[index] = detail, outcome
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for index, outcome := range outcomes {
		switch outcome {
		case strixDetailMissing:
			stats.missing++
		case strixDetailUnreadable:
			stats.unreadable++
		case strixDetailMerged:
			item, _ := items[index].(map[string]any)
			for key, value := range details[index] {
				// A null detail field must not erase a list value, and the
				// list id stays the observation identity.
				if value != nil && key != "id" {
					item[key] = value
				}
			}
		}
	}
	merged, err := json.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("encode strix page with detail: %w", err)
	}
	if len(merged) > MaxPayloadBytes {
		stats.oversized++
		return nil, nil
	}
	return merged, nil
}

// strixPageItems decodes a list page. A malformed page yields no items, so
// ingest reports it exactly as it would without detail.
func strixPageItems(body []byte) (map[string]any, []any) {
	document, err := decodeDocument(body, "application/json")
	if err != nil {
		return nil, nil
	}
	root, _ := document.(map[string]any)
	items, _ := root["items"].([]any)
	return root, items
}

// strixDetailID returns the id of a list item when it can safely name one
// path segment of the detail URL.
func strixDetailID(value any) (string, bool) {
	item, _ := value.(map[string]any)
	id, _ := item["id"].(string)
	id = strings.TrimSpace(id)
	if id == "" || id == "." || id == ".." || len(id) > maxStrixIDBytes {
		return "", false
	}
	return id, true
}

func fetchStrixDetail(ctx context.Context, client *vulnfetch.Fetcher, endpoint string, id string, token string) (map[string]any, strixDetailOutcome, error) {
	body, _, err := client.Get(ctx, endpoint, "Authorization", "Bearer "+token)
	var statusErr *vulnfetch.StatusError
	if errors.As(err, &statusErr) && (statusErr.StatusCode == http.StatusNotFound || statusErr.StatusCode == http.StatusGone) {
		// The finding was deleted after the list page was read.
		return nil, strixDetailMissing, nil
	}
	if err != nil {
		return nil, strixDetailSkipped, err
	}
	record := strixDetailRecord(body)
	if record == nil || text(record, "id") != id {
		return nil, strixDetailUnreadable, nil
	}
	return record, strixDetailMerged, nil
}

// strixDetailRecord returns the finding object of a detail response, or nil
// when the body is oversized or holds no finding. The API returns the bare
// finding; a {"vulnerability": {...}} or {"data": {...}} envelope is accepted
// too.
func strixDetailRecord(body []byte) map[string]any {
	if len(body) > maxStrixDetailBytes {
		return nil
	}
	document, err := decodeDocument(body, "application/json")
	if err != nil {
		return nil
	}
	record, _ := document.(map[string]any)
	if record == nil {
		return nil
	}
	if _, ok := record["id"]; ok {
		return record
	}
	for _, key := range []string{"vulnerability", "data"} {
		if inner, ok := record[key].(map[string]any); ok {
			return inner
		}
	}
	return nil
}
