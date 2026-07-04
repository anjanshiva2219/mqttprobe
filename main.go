// Command mqttprobe assesses an MQTT broker for common security
// misconfigurations: anonymous access, plaintext transport, wildcard
// subscription data exposure, and retained-message leakage.
//
// It is intended for authorized testing only: brokers you own or have written
// permission to assess.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/anjanshiva2219/mqttprobe/internal/probe"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("mqttprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		host         = fs.String("host", "", "broker hostname or IP (required)")
		port         = fs.Int("port", 1883, "broker port")
		useTLS       = fs.Bool("tls", false, "connect with TLS (implies the TLS port if -port is left default)")
		user         = fs.String("user", "", "username for the authenticated check")
		pass         = fs.String("pass", "", "password for the authenticated check")
		duration     = fs.Duration("duration", 5*time.Second, "how long to sample the # and $SYS/# wildcards")
		timeout      = fs.Duration("timeout", 5*time.Second, "per-operation network timeout")
		jsonOut      = fs.Bool("json", false, "emit machine-readable JSON instead of a text report")
		showPayloads = fs.Bool("show-payloads", false, "include a sample of message payloads (may contain sensitive data)")
	)

	fs.Usage = func() {
		fmt.Fprintf(stderr, "mqttprobe assesses an MQTT broker for common security misconfigurations.\n\n")
		fmt.Fprintf(stderr, "Authorized testing only: use it against brokers you own or are permitted to assess.\n\n")
		fmt.Fprintf(stderr, "Usage:\n  mqttprobe -host <broker> [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *host == "" {
		fmt.Fprintln(stderr, "error: -host is required")
		fs.Usage()
		return 2
	}

	// If the user asks for TLS but left the default plaintext port, move to the
	// conventional TLS port so the common case just works.
	p := *port
	if *useTLS && p == 1883 {
		p = 8883
	}

	cfg := probe.Config{
		Host:         *host,
		Port:         p,
		TLS:          *useTLS,
		User:         *user,
		Pass:         *pass,
		Timeout:      *timeout,
		ListenWindow: *duration,
		ShowPayloads: *showPayloads,
		InsecureTLS:  true,
	}

	obs := probe.Run(cfg)
	findings := probe.BuildFindings(obs)
	report := probe.NewReport(obs, findings)

	var err error
	if *jsonOut {
		err = report.WriteJSON(stdout)
	} else {
		err = report.WriteText(stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return 2
	}

	// Non-zero exit when the assessment surfaced a high-severity finding, so
	// the tool is usable as a gate in scripts and CI.
	if probe.HighestSeverity(findings) == probe.SevHigh {
		return 1
	}
	return 0
}
