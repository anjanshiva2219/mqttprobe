package probe

import "strings"

// ConnOutcome is the result of a single MQTT connection attempt, reduced to the
// distinctions that matter for reporting. The mapping in classifyConnErr is
// based on the actual errors paho returns (see the unit tests), not guesses.
type ConnOutcome int

const (
	OutcomeUnknown ConnOutcome = iota
	// OutcomeSuccess: CONNACK accepted the connection.
	OutcomeSuccess
	// OutcomeAuthRejected: the broker answered but refused the credentials
	// (CONNACK "not authorized" / "bad username or password"). This is the
	// signal that authentication is enforced.
	OutcomeAuthRejected
	// OutcomeRefused: no listener accepted the TCP connection.
	OutcomeRefused
	// OutcomeTimeout: the connection attempt did not complete in time
	// (commonly a filtered port).
	OutcomeTimeout
	// OutcomeError: some other transport error (TLS handshake, reset, etc.).
	OutcomeError
)

func (o ConnOutcome) String() string {
	switch o {
	case OutcomeSuccess:
		return "success"
	case OutcomeAuthRejected:
		return "auth-rejected"
	case OutcomeRefused:
		return "refused"
	case OutcomeTimeout:
		return "timeout"
	case OutcomeError:
		return "error"
	default:
		return "unknown"
	}
}

// classifyConnErr turns paho's (waited, err) result into a ConnOutcome.
//
// paho's token.WaitTimeout returns false only when the wait itself timed out;
// it returns true even when the connection was rejected, so the real signal is
// the error value. Observed error strings against mosquitto 2.x:
//
//	success                 -> err == nil
//	auth required, no creds -> "not Authorized"
//	auth required, bad pass -> "not Authorized"
//	closed port             -> "network Error : dial tcp ...: connection refused"
func classifyConnErr(waited bool, err error) ConnOutcome {
	if err == nil {
		if !waited {
			// No error but the wait timed out: treat as a timeout so we do
			// not claim a success we never confirmed.
			return OutcomeTimeout
		}
		return OutcomeSuccess
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return OutcomeRefused
	case strings.Contains(msg, "not auth"), // "not Authorized" / "not Authorised"
		strings.Contains(msg, "bad user name or password"),
		strings.Contains(msg, "not authoris"):
		return OutcomeAuthRejected
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"),
		strings.Contains(msg, "i/o timeout"):
		return OutcomeTimeout
	default:
		return OutcomeError
	}
}
