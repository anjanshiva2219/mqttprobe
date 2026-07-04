package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Report is the machine-readable result of a run.
type Report struct {
	Target       string         `json:"target"`
	TLS          bool           `json:"tls"`
	Findings     []Finding      `json:"findings"`
	Summary      map[string]int `json:"summary"`
	Observations Observations   `json:"observations"`
}

// NewReport assembles a Report from observations and their findings.
func NewReport(o Observations, findings []Finding) Report {
	return Report{
		Target:       fmt.Sprintf("%s:%d", o.Host, o.Port),
		TLS:          o.TLS,
		Findings:     findings,
		Summary:      CountBySeverity(findings),
		Observations: o,
	}
}

// WriteJSON emits the report as indented JSON.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText emits a human-readable report.
func (r Report) WriteText(w io.Writer) error {
	var b strings.Builder

	transport := "plaintext"
	if r.TLS {
		transport = "TLS"
	}
	fmt.Fprintf(&b, "mqttprobe report for %s (%s)\n", r.Target, transport)
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 60))

	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	// Summary line, most severe first.
	order := []Severity{SevHigh, SevMedium, SevLow, SevInfo}
	var parts []string
	for _, s := range order {
		if n := r.Summary[s.String()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s.String()))
		}
	}
	fmt.Fprintf(&b, "Findings: %s\n\n", strings.Join(parts, ", "))

	for _, f := range r.Findings {
		fmt.Fprintf(&b, "[%-6s] %s\n", f.Severity, f.Title)
		for _, line := range wrap(f.Detail, 72) {
			fmt.Fprintf(&b, "         %s\n", line)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "         evidence: %s\n", f.Evidence)
		}
		b.WriteString("\n")
	}

	// Sample topic names, if any were collected.
	if len(r.Observations.SampleTopics) > 0 {
		fmt.Fprintf(&b, "Sample of observed topics (%d shown):\n", len(r.Observations.SampleTopics))
		for _, t := range r.Observations.SampleTopics {
			fmt.Fprintf(&b, "  - %s\n", t)
		}
		b.WriteString("\n")
	}
	if len(r.Observations.SamplePayloads) > 0 {
		b.WriteString("Sample payloads (-show-payloads):\n")
		for _, p := range r.Observations.SamplePayloads {
			tag := ""
			if p.Retained {
				tag = " [retained]"
			}
			fmt.Fprintf(&b, "  - %s%s: %s\n", p.Topic, tag, p.Payload)
		}
		b.WriteString("\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// wrap breaks text into lines no longer than width, on word boundaries.
func wrap(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	line := words[0]
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = w
			continue
		}
		line += " " + w
	}
	lines = append(lines, line)
	return lines
}
