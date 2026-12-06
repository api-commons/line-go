package ratelimit

import (
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	line "github.com/api-commons/line-go"
)

// A line that sees many clients keeps only the windows still open.
func TestSweepDropsWindowsThatAreOver(t *testing.T) {
	c := &counter{Limit: line.Limit{Name: "default", Limit: 10, Window: time.Minute, Key: "ip"}, windows: map[string]*window{}}
	t0 := time.Now()
	for i := 0; i < 1000; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250) + ":1"
		c.hit(r, t0)
	}
	if len(c.windows) != 1000 {
		t.Fatalf("windows: %d", len(c.windows))
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1"
	if n, _ := c.hit(r, t0.Add(30*time.Second)); n != 1 || len(c.windows) != 1001 {
		t.Fatalf("mid-window: count %d, windows %d", n, len(c.windows))
	}
	c.hit(r, t0.Add(61*time.Second))
	if len(c.windows) != 1 {
		t.Fatalf("after the window: %d windows kept", len(c.windows))
	}
}
