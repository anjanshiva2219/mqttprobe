package probe

import "time"

// SamplePayload is a captured message, only retained when -show-payloads is set.
type SamplePayload struct {
	Topic    string `json:"topic"`
	Retained bool   `json:"retained"`
	Payload  string `json:"payload"`
}

// Observations holds the raw facts gathered from a broker. It carries no
// judgement: BuildFindings turns it into severity-tagged findings. Keeping the
// two apart is what lets the classification logic be unit tested without a live
// broker.
type Observations struct {
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	TLS          bool          `json:"tls"`
	Timeout      time.Duration `json:"-"`
	ListenWindow time.Duration `json:"-"`

	// Anonymous connect attempt (no credentials).
	AnonAttempted bool        `json:"anon_attempted"`
	AnonOutcome   ConnOutcome `json:"-"`
	AnonError     string      `json:"anon_error,omitempty"`

	// Authenticated connect attempt (only when -user is supplied).
	AuthAttempted bool        `json:"auth_attempted"`
	AuthUser      string      `json:"auth_user,omitempty"`
	AuthOutcome   ConnOutcome `json:"-"`
	AuthError     string      `json:"auth_error,omitempty"`

	// BrokerVersion is best-effort, read from the retained $SYS/broker/version
	// topic if the broker publishes it and we are allowed to subscribe.
	BrokerVersion string `json:"broker_version,omitempty"`

	// Transport exposure, probed with lightweight TCP / TLS dials.
	PlaintextPort int  `json:"plaintext_port"`
	PlaintextOpen bool `json:"plaintext_open"`
	TLSPort       int  `json:"tls_port"`
	TLSOpen       bool `json:"tls_open"`

	// Wildcard subscription sample. ListenViaAnon records whether the
	// connection used for the sample was unauthenticated, which decides how
	// serious any exposed data is.
	ListenPerformed bool            `json:"listen_performed"`
	ListenViaAnon   bool            `json:"listen_via_anon"`
	TopicCount      int             `json:"topic_count"`
	MessageCount    int             `json:"message_count"`
	RetainedCount   int             `json:"retained_count"`
	SysTopicCount   int             `json:"sys_topic_count"`
	SampleTopics    []string        `json:"sample_topics,omitempty"`
	SamplePayloads  []SamplePayload `json:"sample_payloads,omitempty"`
}

// AnonOutcomeText / AuthOutcomeText expose the outcome enum as text for JSON.
func (o Observations) AnonOutcomeText() string { return o.AnonOutcome.String() }
func (o Observations) AuthOutcomeText() string { return o.AuthOutcome.String() }
