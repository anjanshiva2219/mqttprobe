# mqttprobe

`mqttprobe` is a command line tool that checks an MQTT broker for common security
misconfigurations and prints a severity-tagged report. MQTT is the default
messaging protocol for a lot of IoT and industrial deployments, and brokers are
frequently exposed to the internet with anonymous access enabled, no TLS, and
topic trees that hand every sensor reading and control message to anyone who
subscribes to the `#` wildcard. This tool connects the way an attacker would and
tells you which of those problems are present.

## Authorized use only

Point this at brokers you own or have written permission to test (your own
lab, a sanctioned pentest, a CTF). Connecting to and subscribing across a broker
you do not control can be unlawful and can disrupt the systems behind it. You are
responsible for staying in scope.

## Install

Requires Go 1.26 or newer.

```
go install github.com/anjanshiva2219/mqttprobe@latest
```

Or build from a checkout:

```
git clone https://github.com/anjanshiva2219/mqttprobe
cd mqttprobe
go build -o mqttprobe .
```

## Usage

```
mqttprobe -host <broker> [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-host` | (required) | Broker hostname or IP. |
| `-port` | `1883` | Broker port. With `-tls` and the default port, it switches to 8883. |
| `-tls` | `false` | Connect over TLS. |
| `-user` | | Username for the authenticated check. |
| `-pass` | | Password for the authenticated check. |
| `-duration` | `5s` | How long to sample the `#` and `$SYS/#` wildcards. |
| `-timeout` | `5s` | Per-operation network timeout. |
| `-json` | `false` | Emit machine-readable JSON instead of the text report. |
| `-show-payloads` | `false` | Include a sample of message payloads. Off by default because payloads can be sensitive. |

The exit code is `1` when the run surfaces a HIGH finding and `0` otherwise, so
you can use it as a gate in a script or pipeline.

## Example output

Against a broker with `allow_anonymous true` and a few retained messages:

```
$ mqttprobe -host 127.0.0.1 -port 1883 -duration 5s

mqttprobe report for 127.0.0.1:1883 (plaintext)
============================================================
Findings: 2 HIGH, 3 MEDIUM, 1 LOW, 1 INFO

[HIGH  ] Anonymous access allowed
         The broker accepted a connection with no username or password. Anyone
         who can reach it can publish and subscribe.
         evidence: CONNACK accepted a credential-less connection

[HIGH  ] Application data exposed to wildcard subscription
         Subscribing to the # wildcard exposed live application traffic to an
         unauthenticated subscriber. Any client that can subscribe can read all
         published data.
         evidence: 3 messages across 3 topics observed in a 5s window

[MEDIUM] Plaintext MQTT in use
         The successful connection used plain TCP with no TLS. Credentials and
         message payloads travel unencrypted and can be read or modified by
         anyone on the path.
         evidence: connected to 127.0.0.1:1883 without TLS

[MEDIUM] Retained messages present
         Retained messages are stored by the broker and delivered immediately to
         any new subscriber, so they expose data long after it was published.
         evidence: 3 retained messages observed

[MEDIUM] $SYS diagnostic topics readable
         The broker exposed $SYS diagnostic topics to an unauthenticated client
         (client counts, uptime, version, byte counters). These leak internal
         state to anyone.
         evidence: 55 $SYS topics observed

[LOW   ] Plaintext MQTT port open
         The standard cleartext MQTT port is accepting connections. Prefer TLS on
         8883 and firewall the plaintext port if it is not needed.
         evidence: TCP connect succeeded on port 1883

[INFO  ] Broker version disclosed
         The broker publishes its version on a readable diagnostic topic, which
         helps an attacker match known CVEs.
         evidence: mosquitto version 2.1.2

Sample of observed topics (3 shown):
  - factory/line1/temperature
  - factory/line1/status
  - building/hvac/setpoint
```

Reconfigured with `allow_anonymous false` and a password file, run with correct
credentials, the two findings that change are the anonymous check and the
authenticated check:

```
$ mqttprobe -host 127.0.0.1 -port 1883 -user probeuser -pass Str0ngPass123 -duration 5s

[INFO  ] Anonymous access denied
         The broker rejected a credential-less connection, so authentication is
         enforced.
         evidence: not Authorized

[INFO  ] Supplied credentials accepted
         The broker accepted the provided username and password.
         evidence: authenticated as "probeuser"
```

The full, untrimmed output of both runs is in [`examples/`](examples/).

## How it works

1. It makes a plain TCP dial to the standard plaintext port (1883) and a TLS
   handshake to the standard TLS port (8883) to report which transports are
   reachable.
2. It attempts an MQTT connection with no credentials and classifies the CONNACK
   result. A successful credential-less connection is the anonymous-access
   finding. A rejection means authentication is enforced.
3. If `-user` is supplied it makes a second connection with those credentials and
   reports whether they were accepted.
4. Using whichever connection succeeded (preferring the anonymous one, so the
   report reflects what an unauthenticated attacker sees), it subscribes to `#`
   and `$SYS/#` for the sample window and counts topics, messages, retained
   messages, and `$SYS` diagnostic topics. The broker version, when present, is
   read from the retained `$SYS/broker/version` topic.

Raw observations are kept separate from the findings. The classification logic is
pure and unit tested, so `go test` runs without a live broker.

## Limitations

- Version detection is best effort. It relies on the broker publishing
  `$SYS/broker/version` and letting the client read it. Brokers that disable
  `$SYS` or lock it down will report no version even though one exists.
- The wildcard listen is time-bounded. It samples traffic during the window and
  does not exhaust the topic tree, so a quiet broker or a short window can miss
  data that a longer capture would find. Counts are a lower bound.
- The transport checks assume the conventional ports (1883 plaintext, 8883 TLS).
  A broker on non-standard ports will still be probed on `-host:-port`, but the
  standard-port exposure lines reflect 1883 and 8883.
- TLS connections skip certificate verification, since assessment targets often
  use self-signed certs. The tool reports that a TLS listener works, not that its
  certificate chain is valid.
- It reports observations, not remediation for your specific deployment. Treat
  the findings as a starting point.

## License

MIT. See [LICENSE](LICENSE).
