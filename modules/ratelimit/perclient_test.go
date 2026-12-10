package ratelimit

import (
	"net/http/httptest"
	"testing"
	"time"

	line "github.com/api-commons/line-go"
)

func TestPerClientPlanKeysByAddress(t *testing.T) {
	c := &counter{Limit: line.Limit{Name: "plan", Limit: 1, Window: time.Minute, Key: "consumer"}, windows: map[string]*window{}}
	req := func(addr string, per bool) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		r = line.WithPlanLimits(r, &line.PlanLimits{Plan: "anonymous", PerClient: per})
		r = line.WithConsumer(r, "anonymous")
		return c.key(r)
	}
	if a, b := req("1.1.1.1:1", true), req("2.2.2.2:1", true); a == b {
		t.Fatalf("per-client callers share a key: %s", a)
	}
	if a, b := req("1.1.1.1:1", false), req("2.2.2.2:1", false); a != b {
		t.Fatalf("one consumer split by address: %s %s", a, b)
	}
}
