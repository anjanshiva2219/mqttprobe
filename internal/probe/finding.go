package probe

import (
	"fmt"
	"sort"
)

// Severity ranks a finding by how much it should worry an operator.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
)

func (s Severity) String() string {
	switch s {
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MEDIUM"
	case SevLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// MarshalJSON emits the severity as its text label rather than an integer so
// the JSON output is readable on its own.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// UnmarshalJSON accepts the text label so reports round-trip through JSON.
func (s *Severity) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case `"HIGH"`:
		*s = SevHigh
	case `"MEDIUM"`:
		*s = SevMedium
	case `"LOW"`:
		*s = SevLow
	case `"INFO"`:
		*s = SevInfo
	default:
		return fmt.Errorf("unknown severity %s", b)
	}
	return nil
}

// Finding is a single security-relevant observation about a broker.
type Finding struct {
	// ID is a short stable slug so findings can be referenced or filtered.
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// Detail explains what the finding means and why it matters.
	Detail string `json:"detail"`
	// Evidence records the concrete observation that produced the finding.
	Evidence string `json:"evidence,omitempty"`
}

func (f Finding) String() string {
	if f.Evidence != "" {
		return fmt.Sprintf("[%s] %s: %s (%s)", f.Severity, f.Title, f.Detail, f.Evidence)
	}
	return fmt.Sprintf("[%s] %s: %s", f.Severity, f.Title, f.Detail)
}

// sortFindings orders findings by descending severity, then by ID so the output
// is stable across runs.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		return fs[i].ID < fs[j].ID
	})
}

// HighestSeverity returns the most severe level among the findings, or SevInfo
// if the slice is empty.
func HighestSeverity(fs []Finding) Severity {
	top := SevInfo
	for _, f := range fs {
		if f.Severity > top {
			top = f.Severity
		}
	}
	return top
}

// CountBySeverity tallies findings per severity label.
func CountBySeverity(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.Severity.String()]++
	}
	return out
}
