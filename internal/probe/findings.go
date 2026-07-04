package probe

import "fmt"

// plural renders a count with a singular or plural noun ("1 topic", "3 topics").
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// BuildFindings converts raw observations into severity-tagged findings. It is
// pure: given the same Observations it always returns the same findings, which
// is what the unit tests rely on.
func BuildFindings(o Observations) []Finding {
	var fs []Finding

	// Reachability and the primary connection result.
	switch o.AnonOutcome {
	case OutcomeRefused:
		fs = append(fs, Finding{
			ID:       "connect-refused",
			Title:    "Broker not reachable",
			Severity: SevInfo,
			Detail:   "The target refused the connection; nothing was listening on the probed port.",
			Evidence: o.AnonError,
		})
	case OutcomeTimeout:
		fs = append(fs, Finding{
			ID:       "connect-timeout",
			Title:    "Connection timed out",
			Severity: SevInfo,
			Detail:   "The connection attempt did not complete in time, which usually means a filtered port or an unreachable host.",
			Evidence: o.AnonError,
		})
	case OutcomeError:
		fs = append(fs, Finding{
			ID:       "connect-error",
			Title:    "Connection error",
			Severity: SevLow,
			Detail:   "The broker could not be reached because of a transport error (for example a failed TLS handshake).",
			Evidence: o.AnonError,
		})
	}

	// Anonymous access is the headline check.
	switch o.AnonOutcome {
	case OutcomeSuccess:
		fs = append(fs, Finding{
			ID:       "anonymous-access",
			Title:    "Anonymous access allowed",
			Severity: SevHigh,
			Detail:   "The broker accepted a connection with no username or password. Anyone who can reach it can publish and subscribe.",
			Evidence: "CONNACK accepted a credential-less connection",
		})
	case OutcomeAuthRejected:
		fs = append(fs, Finding{
			ID:       "anonymous-denied",
			Title:    "Anonymous access denied",
			Severity: SevInfo,
			Detail:   "The broker rejected a credential-less connection, so authentication is enforced.",
			Evidence: o.AnonError,
		})
	}

	// Transport: plaintext MQTT exposes credentials and payloads on the wire.
	if o.AnonOutcome == OutcomeSuccess || o.AuthOutcome == OutcomeSuccess {
		if !o.TLS {
			fs = append(fs, Finding{
				ID:       "plaintext-transport",
				Title:    "Plaintext MQTT in use",
				Severity: SevMedium,
				Detail:   "The successful connection used plain TCP with no TLS. Credentials and message payloads travel unencrypted and can be read or modified by anyone on the path.",
				Evidence: fmt.Sprintf("connected to %s:%d without TLS", o.Host, o.Port),
			})
		}
	}
	if o.PlaintextOpen {
		fs = append(fs, Finding{
			ID:       "plaintext-port-open",
			Title:    "Plaintext MQTT port open",
			Severity: SevLow,
			Detail:   "The standard cleartext MQTT port is accepting connections. Prefer TLS on 8883 and firewall the plaintext port if it is not needed.",
			Evidence: fmt.Sprintf("TCP connect succeeded on port %d", o.PlaintextPort),
		})
	}
	if o.TLSOpen {
		fs = append(fs, Finding{
			ID:       "tls-port-open",
			Title:    "TLS MQTT port available",
			Severity: SevInfo,
			Detail:   "The broker accepts TLS connections, which is the recommended transport.",
			Evidence: fmt.Sprintf("TLS handshake succeeded on port %d", o.TLSPort),
		})
	}

	// Broker version, best effort.
	if o.BrokerVersion != "" {
		fs = append(fs, Finding{
			ID:       "broker-version",
			Title:    "Broker version disclosed",
			Severity: SevInfo,
			Detail:   "The broker publishes its version on a readable diagnostic topic, which helps an attacker match known CVEs.",
			Evidence: o.BrokerVersion,
		})
	}

	// $SYS diagnostic topics readable by whoever ran the sample.
	if o.ListenPerformed && o.SysTopicCount > 0 {
		sev := SevLow
		detail := "The broker exposed $SYS diagnostic topics (client counts, uptime, version, byte counters). These aid reconnaissance."
		if o.ListenViaAnon {
			sev = SevMedium
			detail = "The broker exposed $SYS diagnostic topics to an unauthenticated client (client counts, uptime, version, byte counters). These leak internal state to anyone."
		}
		fs = append(fs, Finding{
			ID:       "sys-topics-readable",
			Title:    "$SYS diagnostic topics readable",
			Severity: sev,
			Detail:   detail,
			Evidence: fmt.Sprintf("%s observed", plural(o.SysTopicCount, "$SYS topic")),
		})
	}

	// Wildcard subscription leakage: application data visible to a subscriber.
	if o.ListenPerformed {
		appMsgs := o.MessageCount
		if appMsgs > 0 {
			sev := SevMedium
			who := "a subscriber"
			if o.ListenViaAnon {
				sev = SevHigh
				who = "an unauthenticated subscriber"
			}
			fs = append(fs, Finding{
				ID:       "wildcard-leakage",
				Title:    "Application data exposed to wildcard subscription",
				Severity: sev,
				Detail:   fmt.Sprintf("Subscribing to the # wildcard exposed live application traffic to %s. Any client that can subscribe can read all published data.", who),
				Evidence: fmt.Sprintf("%s across %s observed in a %s window", plural(o.MessageCount, "message"), plural(o.TopicCount, "topic"), o.ListenWindow),
			})
		} else {
			fs = append(fs, Finding{
				ID:       "wildcard-quiet",
				Title:    "No application messages during sample",
				Severity: SevInfo,
				Detail:   "No non-$SYS messages were seen while subscribed to the # wildcard. The window is time-bounded, so this is a sample and not proof the broker is idle.",
				Evidence: fmt.Sprintf("no application messages in a %s window", o.ListenWindow),
			})
		}
	}

	// Retained messages persist and are delivered to new subscribers.
	if o.ListenPerformed && o.RetainedCount > 0 {
		sev := SevLow
		if o.ListenViaAnon {
			sev = SevMedium
		}
		fs = append(fs, Finding{
			ID:       "retained-messages",
			Title:    "Retained messages present",
			Severity: sev,
			Detail:   "Retained messages are stored by the broker and delivered immediately to any new subscriber, so they expose data long after it was published.",
			Evidence: fmt.Sprintf("%s observed", plural(o.RetainedCount, "retained message")),
		})
	}

	// Result of the explicit authenticated check.
	if o.AuthAttempted {
		switch o.AuthOutcome {
		case OutcomeSuccess:
			fs = append(fs, Finding{
				ID:       "auth-success",
				Title:    "Supplied credentials accepted",
				Severity: SevInfo,
				Detail:   "The broker accepted the provided username and password.",
				Evidence: fmt.Sprintf("authenticated as %q", o.AuthUser),
			})
		case OutcomeAuthRejected:
			fs = append(fs, Finding{
				ID:       "auth-rejected",
				Title:    "Supplied credentials rejected",
				Severity: SevInfo,
				Detail:   "The broker rejected the provided username and password.",
				Evidence: o.AuthError,
			})
		case OutcomeRefused, OutcomeTimeout, OutcomeError:
			fs = append(fs, Finding{
				ID:       "auth-unreachable",
				Title:    "Authenticated check could not connect",
				Severity: SevLow,
				Detail:   "The authenticated connection attempt failed before reaching the credential check.",
				Evidence: o.AuthError,
			})
		}
	}

	sortFindings(fs)
	return fs
}
