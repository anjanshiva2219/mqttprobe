package probe

import (
	"errors"
	"testing"
)

func TestClassifyConnErr(t *testing.T) {
	tests := []struct {
		name   string
		waited bool
		err    error
		want   ConnOutcome
	}{
		{"success", true, nil, OutcomeSuccess},
		{"success but not waited is treated as timeout", false, nil, OutcomeTimeout},
		// The strings below are the actual values paho returns against
		// mosquitto 2.x, captured before the classifier was written.
		{"auth required no creds", true, errors.New("not Authorized"), OutcomeAuthRejected},
		{"auth required bad creds", true, errors.New("not Authorized"), OutcomeAuthRejected},
		{"bad username or password", true, errors.New("bad user name or password"), OutcomeAuthRejected},
		{"port closed", true, errors.New("network Error : dial tcp 127.0.0.1:1999: connect: connection refused"), OutcomeRefused},
		{"i/o timeout", true, errors.New("read tcp 10.0.0.1:52000->10.0.0.2:1883: i/o timeout"), OutcomeTimeout},
		{"tls handshake failure", true, errors.New("x509: certificate signed by unknown authority"), OutcomeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyConnErr(tt.waited, tt.err); got != tt.want {
				t.Fatalf("classifyConnErr(%v, %v) = %v, want %v", tt.waited, tt.err, got, tt.want)
			}
		})
	}
}

func TestConnOutcomeString(t *testing.T) {
	cases := map[ConnOutcome]string{
		OutcomeSuccess:      "success",
		OutcomeAuthRejected: "auth-rejected",
		OutcomeRefused:      "refused",
		OutcomeTimeout:      "timeout",
		OutcomeError:        "error",
		OutcomeUnknown:      "unknown",
	}
	for o, want := range cases {
		if got := o.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", o, got, want)
		}
	}
}
