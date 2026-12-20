package attackpath

import (
	"context"
	"sort"
	"strings"
)

// MaxPivotBuckets bounds each pivot dimension in a summary.
const MaxPivotBuckets = 25

// PivotSummary counts attack paths by pivot over a bounded sample of the
// highest-ranked paths. SampleSize is the number of paths counted and
// TotalPaths the number the graph store matched; Truncated is set when the
// sample does not cover every matched path.
type PivotSummary struct {
	TenantID           string         `json:"tenant_id"`
	Filters            Filters        `json:"filters"`
	RiskModelVersion   string         `json:"risk_model_version"`
	SampleSize         int            `json:"sample_size"`
	TotalPaths         int            `json:"total_paths"`
	Truncated          bool           `json:"truncated"`
	VulnerablePaths    int            `json:"vulnerable_paths"`
	ExploitablePaths   int            `json:"exploitable_paths"`
	Levels             map[string]int `json:"levels"`
	Vulnerabilities    []PivotBucket  `json:"vulnerabilities"`
	Packages           []PivotBucket  `json:"packages"`
	Accounts           []PivotBucket  `json:"accounts"`
	Principals         []PivotBucket  `json:"principals"`
	EntryTypes         []PivotBucket  `json:"entry_types"`
	ExposedResources   []PivotBucket  `json:"exposed_resources"`
	VulnerableCarriers []PivotBucket  `json:"vulnerable_carriers"`
}

// PivotBucket is one pivot value. Value is what the matching list pivot
// accepts (a URN, CVE, package name, or entity type).
type PivotBucket struct {
	Value       string `json:"value"`
	Label       string `json:"label,omitempty"`
	EntityType  string `json:"entity_type,omitempty"`
	Paths       int    `json:"paths"`
	MaxScore    int    `json:"max_score"`
	Exploitable bool   `json:"exploitable,omitempty"`
}

// Summarize lists up to MaxLimit paths for the request's filters and pivots
// and counts them by vulnerability, package, account, principal, entry type,
// exposed resource, and vulnerable carrier.
func (e *Engine) Summarize(ctx context.Context, request Request) (*PivotSummary, error) {
	request.Limit = MaxLimit
	result, err := e.Traverse(ctx, request)
	if err != nil {
		return nil, err
	}
	return SummarizeResult(result), nil
}

// SummarizeResult counts an already listed result by pivot.
func SummarizeResult(result *Result) *PivotSummary {
	summary := &PivotSummary{
		Levels:             map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
		Vulnerabilities:    []PivotBucket{},
		Packages:           []PivotBucket{},
		Accounts:           []PivotBucket{},
		Principals:         []PivotBucket{},
		EntryTypes:         []PivotBucket{},
		ExposedResources:   []PivotBucket{},
		VulnerableCarriers: []PivotBucket{},
	}
	if result == nil {
		return summary
	}
	summary.TenantID = result.TenantID
	summary.Filters = result.Filters
	summary.RiskModelVersion = result.RiskModelVersion
	summary.SampleSize = len(result.Paths)
	summary.TotalPaths = max(result.Counts.Paths, len(result.Paths))
	summary.Truncated = result.Truncated || summary.TotalPaths > summary.SampleSize
	vulnerabilities := newPivotCounter()
	packages := newPivotCounter()
	accounts := newPivotCounter()
	principals := newPivotCounter()
	entryTypes := newPivotCounter()
	exposed := newPivotCounter()
	carriers := newPivotCounter()
	for index, path := range result.Paths {
		score := path.Risk.Score
		summary.Levels[path.Risk.Level]++
		if len(path.Vulnerabilities) > 0 {
			summary.VulnerablePaths++
		}
		if path.Risk.ExploitableVulnerabilities > 0 {
			summary.ExploitablePaths++
		}
		accounts.add(index, path.CloudAccount.URN, path.CloudAccount.Label, path.CloudAccount.EntityType, score, false)
		principals.add(index, path.Principal.URN, path.Principal.Label, path.Principal.EntityType, score, false)
		entryTypes.add(index, path.ExposedResource.EntityType, "", "", score, false)
		exposed.add(index, path.ExposedResource.URN, path.ExposedResource.Label, path.ExposedResource.EntityType, score, false)
		for _, vulnerability := range path.Vulnerabilities {
			vulnerabilities.add(index, strings.ToLower(vulnerability.ID), vulnerability.ID, "", score, vulnerability.Exploitable)
			if name := strings.ToLower(strings.TrimSpace(vulnerability.Package)); name != "" {
				packages.add(index, name, vulnerability.Package, "", score, vulnerability.Exploitable)
			}
			carriers.add(index, vulnerability.Carrier.URN, vulnerability.Carrier.Label, vulnerability.Carrier.EntityType, score, vulnerability.Exploitable)
		}
	}
	summary.Vulnerabilities = vulnerabilities.buckets()
	summary.Packages = packages.buckets()
	summary.Accounts = accounts.buckets()
	summary.Principals = principals.buckets()
	summary.EntryTypes = entryTypes.buckets()
	summary.ExposedResources = exposed.buckets()
	summary.VulnerableCarriers = carriers.buckets()
	return summary
}

type pivotCounter struct {
	entries map[string]*PivotBucket
	// lastPath dedupes one path's contributions so Paths counts paths, not
	// vulnerability rows.
	lastPath map[string]int
}

func newPivotCounter() *pivotCounter {
	return &pivotCounter{entries: map[string]*PivotBucket{}, lastPath: map[string]int{}}
}

func (c *pivotCounter) add(pathIndex int, value, label, entityType string, score int, exploitable bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	bucket, ok := c.entries[value]
	if !ok {
		bucket = &PivotBucket{Value: value, Label: strings.TrimSpace(label), EntityType: strings.TrimSpace(entityType)}
		c.entries[value] = bucket
	}
	bucket.Exploitable = bucket.Exploitable || exploitable
	if score > bucket.MaxScore {
		bucket.MaxScore = score
	}
	if last, counted := c.lastPath[value]; counted && last == pathIndex {
		return
	}
	c.lastPath[value] = pathIndex
	bucket.Paths++
}

func (c *pivotCounter) buckets() []PivotBucket {
	buckets := make([]PivotBucket, 0, len(c.entries))
	for _, bucket := range c.entries {
		buckets = append(buckets, *bucket)
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].Paths != buckets[j].Paths {
			return buckets[i].Paths > buckets[j].Paths
		}
		if buckets[i].MaxScore != buckets[j].MaxScore {
			return buckets[i].MaxScore > buckets[j].MaxScore
		}
		return buckets[i].Value < buckets[j].Value
	})
	if len(buckets) > MaxPivotBuckets {
		buckets = buckets[:MaxPivotBuckets]
	}
	return buckets
}
