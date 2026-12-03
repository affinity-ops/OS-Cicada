// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

// Package velocity — impact.go
//
// Semantic Impact Multipliers for velocity limiting.
//
// Standard velocity counting treats every request as cost=1. This is incorrect
// for bulk operations: a DELETE to /api/v1/users/123 (1 record) and a DELETE
// to /api/v1/users/bulk (5,000 records) both count as "1 delete."
//
// Impact multipliers solve this by inspecting the URL path and request body
// for bulk indicators and multiplying the velocity cost accordingly. A single
// bulk-delete call that would wipe 5,000 records costs 100x in the velocity
// window, causing it to hit the z-score anomaly threshold immediately — even
// if it's the agent's first call of the hour.
//
// This is Pillar 4 of the Multi-Faceted Agent Governance model:
// "Limit impact per hour, not just call count."
package velocity

import (
	"encoding/json"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Default multiplier for bulk operations — configurable via env var.
// 100x means a single bulk call costs the same as 100 individual calls
// in the velocity window. This is intentionally aggressive: bulk operations
// are the highest-risk vector for data destruction.
const defaultBulkMultiplier = 100

// Default multiplier for operations targeting many records — e.g., a payload
// containing an array of 50+ items. Less aggressive than bulk endpoint hits
// because array payloads could be legitimate batch processing.
const defaultArrayMultiplier = 10

// ImpactWeight contains the computed multiplier and the reason it was assigned.
type ImpactWeight struct {
	Multiplier int64  // How many "calls" this request counts as
	Reason     string // Human-readable reason for the multiplier (for audit log)
	Indicator  string // Which indicator triggered: "bulk_url", "array_payload", "none"
}

// bulkPathSegments are URL path segments that indicate bulk/batch operations.
// If any of these appear in the URL path, the request is treated as a bulk op.
var bulkPathSegments = []string{
	"/bulk",
	"/batch",
	"/mass-",
	"/mass_",
	"/all",
	"/purge",
	"/truncate",
	"/wipe",
}

// ComputeImpact inspects the target URL and request body for bulk indicators
// and returns an impact weight multiplier.
//
// Detection layers (evaluated in order, first match wins):
//  1. URL path contains a bulk indicator segment → bulkMultiplier (default 100x)
//  2. Request body is a JSON array with >arrayThreshold items → arrayMultiplier (default 10x)
//  3. Neither → multiplier = 1 (normal request)
//
// This function is intentionally conservative: it only looks at structural
// indicators (URL segments and JSON shape), never at the content of individual
// records. This keeps it fast (no deep payload inspection) and deterministic
// (no ML or heuristics).
func ComputeImpact(targetURL, body, httpMethod string) ImpactWeight {
	method := strings.ToUpper(httpMethod)

	// GET/HEAD/OPTIONS are not velocity-limited at all — no impact to compute.
	if method == "GET" || method == "HEAD" || method == "OPTIONS" {
		return ImpactWeight{Multiplier: 1, Reason: "read method — not impact-weighted", Indicator: "none"}
	}

	// ── Layer 1: Bulk URL path detection (with iterative percent-decoding) ──
	urlLower := normalizeImpactURL(targetURL)
	for _, seg := range bulkPathSegments {
		if strings.Contains(urlLower, seg) {
			mult := bulkMultiplier()
			return ImpactWeight{
				Multiplier: mult,
				Reason:     "URL contains bulk indicator: " + seg,
				Indicator:  "bulk_url",
			}
		}
	}

	// ── Layer 2: Array payload detection (top-level AND object-wrapped) ───
	trimmed := strings.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '[' || trimmed[0] == '{') {
		arrayLen := countJSONArrayElements(trimmed)
		threshold := arrayThreshold()
		if arrayLen > threshold {
			mult := arrayMultiplier()
			return ImpactWeight{
				Multiplier: mult,
				Reason:     "payload contains JSON array with " + strconv.Itoa(arrayLen) + " elements (threshold: " + strconv.Itoa(threshold) + ")",
				Indicator:  "array_payload",
			}
		}
	}

	// ── No bulk indicators — normal request ──────────────────────────────
	return ImpactWeight{Multiplier: 1, Reason: "no bulk indicators detected", Indicator: "none"}
}

// normalizeImpactURL iteratively percent-decodes (up to 4 passes) and
// normalizes backslashes so encoded bulk paths (e.g. /%62ulk, /%2562ulk,
// /%2fbulk) cannot evade bulk URL detection (H-08).
func normalizeImpactURL(rawURL string) string {
	s := rawURL
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	s = strings.ReplaceAll(s, "\\", "/")
	return strings.ToLower(s)
}

// countJSONArrayElements structurally walks a JSON payload (top-level array
// OR object-wrapped arrays such as {"ids":[...]} and duplicate keys) and
// returns the maximum array length found (H-08).
func countJSONArrayElements(body string) int {
	trimmed := strings.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '[' && trimmed[0] != '{') {
		return 0
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()

	maxLen := 0
	var walk func(tok json.Token, depth int) error
	walk = func(tok json.Token, depth int) error {
		if depth > 64 {
			return nil
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '[':
			count := 0
			for dec.More() {
				count++
				elemTok, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walk(elemTok, depth+1); err != nil {
					return err
				}
			}
			if count > maxLen {
				maxLen = count
			}
			_, err := dec.Token()
			return err
		case '{':
			for dec.More() {
				if _, err := dec.Token(); err != nil {
					return err
				}
				vTok, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walk(vTok, depth+1); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}

	firstTok, err := dec.Token()
	if err != nil {
		return 0
	}
	if err := walk(firstTok, 0); err != nil {
		return 0
	}
	return maxLen
}

// ── Configurable thresholds ───────────────────────────────────────────────────

func bulkMultiplier() int64 {
	return int64(envInt("VELOCITY_BULK_MULTIPLIER", defaultBulkMultiplier))
}

func arrayMultiplier() int64 {
	return int64(envInt("VELOCITY_ARRAY_MULTIPLIER", defaultArrayMultiplier))
}

func arrayThreshold() int {
	if v := os.Getenv("VELOCITY_ARRAY_THRESHOLD"); v != "" {
		if i, err := strconv.Atoi(v); err == nil && i > 0 {
			return i
		}
	}
	// Default: arrays with >10 elements trigger the multiplier.
	// Single-record POSTs wrapped in an array (common pattern) won't trigger.
	return 10
}
