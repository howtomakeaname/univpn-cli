// Package keepalive drives application-level traffic through an established
// tunnel so an idle session keeps a live data path.
//
// The VPN session already exchanges protocol frames on both TLS channels. Those
// frames keep the gateway session alive, but they are not application traffic:
// a gateway or relay that tracks per-flow state can still let an idle tunnel
// decay. This package periodically opens one real connection to an already
// permitted destination through the same destination policy the local proxy
// uses, then closes it again.
//
// The probe is deliberately conservative:
//   - The target is configured, never discovered, and must already satisfy the
//     allow_cidrs / hosts policy (checked at configuration load time).
//   - Dialing goes through the policy, so a denied target is rejected locally
//     before any packet leaves the stack.
//   - A probe failure is reported and retried on the next tick. It never closes
//     the tunnel: an unreachable target says nothing about the session.
package keepalive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// DefaultInterval is used when the caller leaves Interval unset.
const DefaultInterval = 60 * time.Second

// ProbeTimeout bounds a single probe so a stalled destination cannot hold the
// loop or leak a connection.
const ProbeTimeout = 15 * time.Second

type Options struct {
	// Target is host:port of the permitted destination to probe.
	Target string
	// Interval between probes. Zero selects DefaultInterval.
	Interval time.Duration
	// Dial opens a connection through the VPN destination policy.
	Dial func(context.Context, string, string) (net.Conn, error)
	// OnFailure is called once per failed probe. It never stops the loop.
	OnFailure func(error)
	// ProbeTimeout bounds one probe. Zero selects ProbeTimeout.
	ProbeTimeout time.Duration
}

// Run probes Target until ctx is canceled. It returns ctx.Err().
func Run(ctx context.Context, o Options) error {
	target, interval, err := normalize(o)
	if err != nil {
		return err
	}
	timeout := o.ProbeTimeout
	if timeout <= 0 {
		timeout = ProbeTimeout
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			probe(ctx, target, o, timeout)
		}
	}
}

func normalize(o Options) (target string, interval time.Duration, err error) {
	host, portText, err := net.SplitHostPort(o.Target)
	if err != nil {
		return "", 0, errors.New("keepalive target must be host:port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("keepalive target port must be 1..65535")
	}
	if host == "" {
		return "", 0, errors.New("keepalive target host must not be empty")
	}
	interval = o.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	if o.Dial == nil {
		return "", 0, errors.New("keepalive requires a destination dial function")
	}
	return net.JoinHostPort(host, portText), interval, nil
}

func probe(ctx context.Context, target string, o Options, timeout time.Duration) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := o.Dial(pctx, "tcp", target)
	if err != nil {
		fail(o, fmt.Errorf("keepalive %s: %w", target, err))
		return
	}
	// Closing without reading is intentional: the connection exists to put a
	// real flow on the wire, not to exchange application bytes.
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		fail(o, fmt.Errorf("keepalive %s: close: %w", target, err))
	}
}

// fail reports one probe failure. A nil callback is allowed; the loop keeps
// running either way.
func fail(o Options, err error) {
	if o.OnFailure != nil {
		o.OnFailure(err)
	}
}
