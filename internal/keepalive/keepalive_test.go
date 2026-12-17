package keepalive

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestRunProbesOnIntervalAndStops(t *testing.T) {
	var mu sync.Mutex
	var targets []string
	done := make(chan struct{})
	o := Options{
		Target:   "10.44.0.2:22",
		Interval: 20 * time.Millisecond,
		Dial: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("network=%q", network)
			}
			mu.Lock()
			targets = append(targets, address)
			mu.Unlock()
			if len(targets) == 3 {
				close(done)
			}
			c, _ := net.Pipe()
			return c, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 1)
	go func() { errs <- Run(ctx, o) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("probe loop did not reach the target")
	}
	cancel()
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run ignored cancellation")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(targets) < 3 {
		t.Fatalf("probed %d times", len(targets))
	}
	for _, target := range targets {
		if target != "10.44.0.2:22" {
			t.Fatalf("target=%q", target)
		}
	}
}

func TestRunReportsFailureWithoutStopping(t *testing.T) {
	failure := errors.New("destination denied by allow_cidrs")
	var mu sync.Mutex
	var failures []error
	probes := 0
	o := Options{
		Target:   "atlas.internal:443",
		Interval: 10 * time.Millisecond,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			probes++
			mu.Unlock()
			return nil, failure
		},
		OnFailure: func(err error) {
			mu.Lock()
			failures = append(failures, err)
			mu.Unlock()
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, o)
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(failures)
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("repeated probe failures were not reported")
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, err := range failures {
		if !errors.Is(err, failure) {
			t.Fatalf("failure=%v", err)
		}
	}
	if probes < 2 {
		t.Fatalf("probes=%d", probes)
	}
}

func TestRunRejectsInvalidOptions(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		c, _ := net.Pipe()
		return c, nil
	}
	for _, tc := range []struct {
		name string
		o    Options
	}{
		{"missing port", Options{Target: "10.44.0.2", Dial: dial}},
		{"zero port", Options{Target: "10.44.0.2:0", Dial: dial}},
		{"oversized port", Options{Target: "10.44.0.2:65536", Dial: dial}},
		{"empty host", Options{Target: ":22", Dial: dial}},
		{"no dial", Options{Target: "10.44.0.2:22"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := Run(ctx, tc.o); err == nil {
				t.Fatal("accepted invalid options")
			}
		})
	}
}

func TestDefaultIntervalIsBounded(t *testing.T) {
	if DefaultInterval <= 0 || DefaultInterval > time.Hour {
		t.Fatalf("DefaultInterval=%s", DefaultInterval)
	}
	if ProbeTimeout <= 0 || ProbeTimeout > time.Minute {
		t.Fatalf("ProbeTimeout=%s", ProbeTimeout)
	}
}
