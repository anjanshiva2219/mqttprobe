package probe

import (
	"testing"
	"time"
)

// findingByID is a small helper for the assertions below.
func findingByID(fs []Finding, id string) (Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

func TestBuildFindings_AnonymousAllowedIsHigh(t *testing.T) {
	o := Observations{
		Host:        "broker.test",
		Port:        1883,
		AnonOutcome: OutcomeSuccess,
	}
	fs := BuildFindings(o)
	f, ok := findingByID(fs, "anonymous-access")
	if !ok {
		t.Fatal("expected an anonymous-access finding")
	}
	if f.Severity != SevHigh {
		t.Errorf("anonymous access severity = %v, want HIGH", f.Severity)
	}
	if HighestSeverity(fs) != SevHigh {
		t.Errorf("highest severity = %v, want HIGH", HighestSeverity(fs))
	}
}

func TestBuildFindings_AnonymousDeniedIsInfo(t *testing.T) {
	o := Observations{
		Host:        "broker.test",
		Port:        1883,
		AnonOutcome: OutcomeAuthRejected,
		AnonError:   "not Authorized",
	}
	fs := BuildFindings(o)
	if _, ok := findingByID(fs, "anonymous-access"); ok {
		t.Error("did not expect an anonymous-access finding when auth is enforced")
	}
	f, ok := findingByID(fs, "anonymous-denied")
	if !ok {
		t.Fatal("expected an anonymous-denied finding")
	}
	if f.Severity != SevInfo {
		t.Errorf("anonymous-denied severity = %v, want INFO", f.Severity)
	}
}

func TestBuildFindings_PlaintextTransportWarned(t *testing.T) {
	o := Observations{
		Host:        "broker.test",
		Port:        1883,
		TLS:         false,
		AnonOutcome: OutcomeSuccess,
	}
	fs := BuildFindings(o)
	f, ok := findingByID(fs, "plaintext-transport")
	if !ok {
		t.Fatal("expected a plaintext-transport finding")
	}
	if f.Severity != SevMedium {
		t.Errorf("plaintext severity = %v, want MEDIUM", f.Severity)
	}

	// With TLS the plaintext warning must not appear.
	o.TLS = true
	if _, ok := findingByID(BuildFindings(o), "plaintext-transport"); ok {
		t.Error("did not expect a plaintext-transport finding over TLS")
	}
}

func TestBuildFindings_WildcardLeakageSeverityDependsOnAnon(t *testing.T) {
	base := Observations{
		Host:            "broker.test",
		Port:            1883,
		AnonOutcome:     OutcomeSuccess,
		ListenPerformed: true,
		ListenViaAnon:   true,
		MessageCount:    12,
		TopicCount:      3,
		ListenWindow:    5 * time.Second,
	}
	f, ok := findingByID(BuildFindings(base), "wildcard-leakage")
	if !ok {
		t.Fatal("expected a wildcard-leakage finding")
	}
	if f.Severity != SevHigh {
		t.Errorf("anonymous wildcard leakage = %v, want HIGH", f.Severity)
	}

	// Same data but the sample used credentials: lower severity.
	base.ListenViaAnon = false
	f, _ = findingByID(BuildFindings(base), "wildcard-leakage")
	if f.Severity != SevMedium {
		t.Errorf("authenticated wildcard leakage = %v, want MEDIUM", f.Severity)
	}
}

func TestBuildFindings_QuietWildcardIsInfoNotAbsent(t *testing.T) {
	o := Observations{
		Host:            "broker.test",
		Port:            1883,
		AnonOutcome:     OutcomeSuccess,
		ListenPerformed: true,
		ListenViaAnon:   true,
		MessageCount:    0,
		ListenWindow:    5 * time.Second,
	}
	f, ok := findingByID(BuildFindings(o), "wildcard-quiet")
	if !ok {
		t.Fatal("expected a wildcard-quiet finding when no messages seen")
	}
	if f.Severity != SevInfo {
		t.Errorf("quiet wildcard severity = %v, want INFO", f.Severity)
	}
}

func TestBuildFindings_RetainedMessages(t *testing.T) {
	o := Observations{
		Host:            "broker.test",
		AnonOutcome:     OutcomeSuccess,
		ListenPerformed: true,
		ListenViaAnon:   true,
		RetainedCount:   4,
		ListenWindow:    5 * time.Second,
	}
	f, ok := findingByID(BuildFindings(o), "retained-messages")
	if !ok {
		t.Fatal("expected a retained-messages finding")
	}
	if f.Severity != SevMedium {
		t.Errorf("anonymous retained severity = %v, want MEDIUM", f.Severity)
	}
}

func TestBuildFindings_ConnectionRefused(t *testing.T) {
	o := Observations{
		Host:        "broker.test",
		Port:        1883,
		AnonOutcome: OutcomeRefused,
		AnonError:   "network Error : dial tcp: connect: connection refused",
	}
	fs := BuildFindings(o)
	if _, ok := findingByID(fs, "connect-refused"); !ok {
		t.Fatal("expected a connect-refused finding")
	}
	if _, ok := findingByID(fs, "anonymous-access"); ok {
		t.Error("must not claim anonymous access when the connection was refused")
	}
}

func TestBuildFindings_AuthenticatedCheck(t *testing.T) {
	o := Observations{
		Host:          "broker.test",
		AnonOutcome:   OutcomeAuthRejected,
		AuthAttempted: true,
		AuthUser:      "probeuser",
		AuthOutcome:   OutcomeSuccess,
	}
	f, ok := findingByID(BuildFindings(o), "auth-success")
	if !ok {
		t.Fatal("expected an auth-success finding")
	}
	if f.Severity != SevInfo {
		t.Errorf("auth-success severity = %v, want INFO", f.Severity)
	}
}

func TestBuildFindings_Deterministic(t *testing.T) {
	o := Observations{
		Host:            "broker.test",
		Port:            1883,
		AnonOutcome:     OutcomeSuccess,
		ListenPerformed: true,
		ListenViaAnon:   true,
		MessageCount:    5,
		RetainedCount:   2,
		SysTopicCount:   9,
		ListenWindow:    5 * time.Second,
	}
	first := BuildFindings(o)
	second := BuildFindings(o)
	if len(first) != len(second) {
		t.Fatalf("finding count differs across runs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].ID != second[i].ID || first[i].Severity != second[i].Severity {
			t.Fatalf("finding %d differs across runs: %+v vs %+v", i, first[i], second[i])
		}
	}
	// Findings must be sorted by descending severity.
	for i := 1; i < len(first); i++ {
		if first[i-1].Severity < first[i].Severity {
			t.Fatalf("findings not sorted by severity at %d: %v before %v", i, first[i-1].Severity, first[i].Severity)
		}
	}
}
