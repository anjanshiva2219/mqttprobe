package probe

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// Config holds everything a run needs. It maps directly onto the CLI flags.
type Config struct {
	Host         string
	Port         int
	TLS          bool
	User         string
	Pass         string
	Timeout      time.Duration
	ListenWindow time.Duration
	ShowPayloads bool

	// Standard ports probed for transport exposure, independent of Port.
	PlaintextPort int
	TLSPort       int

	// InsecureTLS skips certificate verification. Assessment tools routinely
	// hit brokers with self-signed certs, so this defaults to true and the
	// limitation is documented.
	InsecureTLS bool

	// maxSample caps how many topic names / payloads are retained.
	maxSample int
}

const defaultMaxSample = 15

// Run probes the broker described by cfg and returns the raw observations.
func Run(cfg Config) Observations {
	if cfg.maxSample == 0 {
		cfg.maxSample = defaultMaxSample
	}
	if cfg.PlaintextPort == 0 {
		cfg.PlaintextPort = 1883
	}
	if cfg.TLSPort == 0 {
		cfg.TLSPort = 8883
	}

	o := Observations{
		Host:          cfg.Host,
		Port:          cfg.Port,
		TLS:           cfg.TLS,
		Timeout:       cfg.Timeout,
		ListenWindow:  cfg.ListenWindow,
		PlaintextPort: cfg.PlaintextPort,
		TLSPort:       cfg.TLSPort,
	}

	// Transport exposure: lightweight, non-fatal dials against the standard
	// ports so the report reflects plaintext vs TLS availability.
	o.PlaintextOpen = tcpOpen(cfg.Host, cfg.PlaintextPort, cfg.Timeout)
	o.TLSOpen = tlsOpen(cfg.Host, cfg.TLSPort, cfg.Timeout)

	// Anonymous connection attempt.
	o.AnonAttempted = true
	anonOutcome, anonErr := attemptConnect(cfg, "", "")
	o.AnonOutcome = anonOutcome
	o.AnonError = anonErr

	// Authenticated attempt, only when credentials were supplied.
	if cfg.User != "" {
		o.AuthAttempted = true
		o.AuthUser = cfg.User
		authOutcome, authErr := attemptConnect(cfg, cfg.User, cfg.Pass)
		o.AuthOutcome = authOutcome
		o.AuthError = authErr
	}

	// Pick a working connection for the wildcard sample. Prefer anonymous, so
	// the finding reflects what an unauthenticated attacker would see.
	var listenUser, listenPass string
	listen := false
	viaAnon := false
	switch {
	case o.AnonOutcome == OutcomeSuccess:
		listen, viaAnon = true, true
	case o.AuthOutcome == OutcomeSuccess:
		listen, listenUser, listenPass = true, cfg.User, cfg.Pass
	}

	if listen {
		o.ListenViaAnon = viaAnon
		sampleWildcard(cfg, listenUser, listenPass, &o)
	}

	return o
}

// attemptConnect makes a single MQTT connection and reports the outcome.
func attemptConnect(cfg Config, user, pass string) (ConnOutcome, string) {
	opts := clientOptions(cfg, user, pass)
	c := mqtt.NewClient(opts)
	tok := c.Connect()
	waited := tok.WaitTimeout(cfg.Timeout + time.Second)
	err := tok.Error()
	c.Disconnect(100)

	outcome := classifyConnErr(waited, err)
	if err != nil {
		return outcome, err.Error()
	}
	if outcome == OutcomeTimeout {
		return outcome, "connection did not complete within the timeout"
	}
	return outcome, ""
}

// sampleWildcard connects, subscribes to # and $SYS/#, and records what it sees
// for the listen window.
func sampleWildcard(cfg Config, user, pass string, o *Observations) {
	col := &collector{
		topics:       map[string]struct{}{},
		sysTopics:    map[string]struct{}{},
		showPayloads: cfg.ShowPayloads,
		maxSample:    cfg.maxSample,
	}

	opts := clientOptions(cfg, user, pass)
	opts.SetDefaultPublishHandler(func(_ mqtt.Client, m mqtt.Message) {
		col.add(m.Topic(), m.Retained(), m.Payload())
	})
	c := mqtt.NewClient(opts)
	if tok := c.Connect(); !tok.WaitTimeout(cfg.Timeout+time.Second) || tok.Error() != nil {
		return
	}
	defer c.Disconnect(200)

	// $SYS is not matched by #, so subscribe to both.
	subs := map[string]byte{"#": 0, "$SYS/#": 0}
	if tok := c.SubscribeMultiple(subs, nil); !tok.WaitTimeout(cfg.Timeout+time.Second) || tok.Error() != nil {
		return
	}

	o.ListenPerformed = true
	time.Sleep(cfg.ListenWindow)
	c.Unsubscribe("#", "$SYS/#")

	col.finish(o)
}

// collector accumulates observed messages in a thread-safe way, since paho
// delivers messages on its own goroutines.
type collector struct {
	mu             sync.Mutex
	topics         map[string]struct{}
	sysTopics      map[string]struct{}
	appMessages    int
	retained       int
	version        string
	sampleTopics   []string
	samplePayloads []SamplePayload
	showPayloads   bool
	maxSample      int
}

func (c *collector) add(topic string, retained bool, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.HasPrefix(topic, "$SYS") {
		c.sysTopics[topic] = struct{}{}
		if topic == "$SYS/broker/version" && c.version == "" {
			c.version = string(payload)
		}
		return
	}

	c.appMessages++
	if _, seen := c.topics[topic]; !seen {
		c.topics[topic] = struct{}{}
		if len(c.sampleTopics) < c.maxSample {
			c.sampleTopics = append(c.sampleTopics, topic)
		}
	}
	if retained {
		c.retained++
	}
	if c.showPayloads && len(c.samplePayloads) < c.maxSample {
		c.samplePayloads = append(c.samplePayloads, SamplePayload{
			Topic:    topic,
			Retained: retained,
			Payload:  string(payload),
		})
	}
}

func (c *collector) finish(o *Observations) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o.TopicCount = len(c.topics)
	o.SysTopicCount = len(c.sysTopics)
	o.MessageCount = c.appMessages
	o.RetainedCount = c.retained
	o.BrokerVersion = c.version
	o.SampleTopics = c.sampleTopics
	o.SamplePayloads = c.samplePayloads
}

// clientOptions builds paho options tuned for one-shot probing: no auto
// reconnect, no connect retry, a bounded timeout, and a unique client ID so two
// probes never evict each other.
func clientOptions(cfg Config, user, pass string) *mqtt.ClientOptions {
	scheme := "tcp"
	if cfg.TLS {
		scheme = "ssl"
	}
	opts := mqtt.NewClientOptions()
	opts.AddBroker(fmt.Sprintf("%s://%s:%d", scheme, cfg.Host, cfg.Port))
	opts.SetClientID(clientID())
	opts.SetConnectTimeout(cfg.Timeout)
	opts.SetAutoReconnect(false)
	opts.SetConnectRetry(false)
	opts.SetCleanSession(true)
	if user != "" {
		opts.SetUsername(user)
		opts.SetPassword(pass)
	}
	if cfg.TLS {
		opts.SetTLSConfig(&tls.Config{InsecureSkipVerify: cfg.InsecureTLS})
	}
	return opts
}

func clientID() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return "mqttprobe-" + string(b)
}

// tcpOpen reports whether a plain TCP connection to host:port succeeds.
func tcpOpen(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// tlsOpen reports whether a TLS handshake to host:port succeeds. Certificate
// verification is skipped because the goal is to detect a working TLS listener,
// not to validate its chain.
func tlsOpen(host string, port int, timeout time.Duration) bool {
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, fmt.Sprint(port)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
