package db

import (
	"context"
	"testing"
	"time"
)

func TestOpenPingTimesOut(t *testing.T) {
	old := pingTimeout
	pingTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pingTimeout = old })

	// 192.0.2.0/24 (TEST-NET-1) is never routed, so the connect hangs
	// until the ping deadline.
	start := time.Now()
	pool, err := Open(context.Background(), "postgres://u:p@192.0.2.1:5432/db?sslmode=disable")
	if err == nil {
		pool.Close()
		t.Fatal("Open succeeded against an unroutable host")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Open took %s, want it bounded by the ping timeout", d)
	}
}
