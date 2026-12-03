// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

package blastradius

import (
	"fmt"
	"strings"
	"testing"
)

func TestAnalyze_JSONParserDifferentials(t *testing.T) {
	// 1. Object-wrapped array >100 items triggers ForceCIBA
	var ids []string
	for i := 0; i < 105; i++ {
		ids = append(ids, fmt.Sprintf(`"user_%d"`, i))
	}
	wrappedBody := fmt.Sprintf(`{"ids":[%s]}`, strings.Join(ids, ","))
	est := Analyze(CriticalityMEDIUM, "POST", wrappedBody, "https://api.example.com/v1/users/deactivate")
	if !est.ForceCIBA {
		t.Fatalf("expected object-wrapped array (105 items) to trigger ForceCIBA, got %+v", est)
	}

	// 2. Unicode-escaped key + whitespace before colon + scientific zero limit
	escBody := `{"\u0061ll" : true}`
	est2 := Analyze(CriticalityMEDIUM, "DELETE", escBody, "https://api.example.com/v1/records")
	if !est2.ForceCIBA {
		t.Fatalf("expected unicode-escaped bulk indicator to trigger ForceCIBA, got %+v", est2)
	}

	sciZeroBody := `{"limit" : 0e0}`
	est3 := Analyze(CriticalityMEDIUM, "DELETE", sciZeroBody, "https://api.example.com/v1/records")
	if !est3.ForceCIBA {
		t.Fatalf("expected scientific notation limit:0e0 to trigger ForceCIBA, got %+v", est3)
	}

	// 3. Unicode-escaped SQL inside JSON string
	sqlEscBody := `{"query": "\u0044ELETE FROM customers"}`
	est4 := Analyze(CriticalityMEDIUM, "POST", sqlEscBody, "https://api.example.com/v1/sql")
	if !est4.ForceCIBA {
		t.Fatalf("expected unicode-escaped DELETE FROM without WHERE to trigger ForceCIBA, got %+v", est4)
	}
}
