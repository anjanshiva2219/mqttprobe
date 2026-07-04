package probe

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleObservations() Observations {
	return Observations{
		Host:            "broker.test",
		Port:            1883,
		TLS:             false,
		AnonOutcome:     OutcomeSuccess,
		PlaintextPort:   1883,
		PlaintextOpen:   true,
		TLSPort:         8883,
		ListenPerformed: true,
		ListenViaAnon:   true,
		MessageCount:    7,
		TopicCount:      2,
		RetainedCount:   2,
		SysTopicCount:   11,
		BrokerVersion:   "mosquitto version 2.1.2",
		SampleTopics:    []string{"sensors/temp", "sensors/humidity"},
		ListenWindow:    5 * time.Second,
	}
}

func TestReportJSONRoundTrip(t *testing.T) {
	o := sampleObservations()
	report := NewReport(o, BuildFindings(o))

	var buf bytes.Buffer
	if err := report.WriteJSON(&buf); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("json did not round-trip: %v", err)
	}
	if back.Target != "broker.test:1883" {
		t.Errorf("target = %q, want broker.test:1883", back.Target)
	}
	if back.Summary["HIGH"] < 1 {
		t.Errorf("expected at least one HIGH in summary, got %v", back.Summary)
	}
	// Severity must serialize as its label, not an integer.
	if !strings.Contains(buf.String(), `"severity": "HIGH"`) {
		t.Error("expected severity to serialize as the string HIGH")
	}
}

func TestReportTextContainsFindings(t *testing.T) {
	o := sampleObservations()
	report := NewReport(o, BuildFindings(o))

	var buf bytes.Buffer
	if err := report.WriteText(&buf); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"mqttprobe report for broker.test:1883",
		"Anonymous access allowed",
		"[HIGH",
		"sensors/temp",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q\n---\n%s", want, out)
		}
	}
}

func TestSummaryCounts(t *testing.T) {
	fs := []Finding{
		{ID: "a", Severity: SevHigh},
		{ID: "b", Severity: SevHigh},
		{ID: "c", Severity: SevLow},
	}
	got := CountBySeverity(fs)
	if got["HIGH"] != 2 || got["LOW"] != 1 {
		t.Errorf("CountBySeverity = %v, want HIGH:2 LOW:1", got)
	}
}

func TestWrap(t *testing.T) {
	lines := wrap("the quick brown fox jumps", 10)
	for _, l := range lines {
		if len(l) > 10 && !strings.Contains(l, " ") {
			continue // a single long word is allowed to exceed width
		}
		if len(l) > 10 {
			t.Errorf("line exceeds width: %q", l)
		}
	}
	if len(lines) < 2 {
		t.Errorf("expected wrapping into multiple lines, got %v", lines)
	}
}
