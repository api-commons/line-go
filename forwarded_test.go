package line

import (
	"net/http/httptest"
	"testing"
)

func TestForwardedClient(t *testing.T) {
	for _, c := range []struct {
		xff  []string
		n    int
		want string
	}{
		{[]string{"6.6.6.6, 1.2.3.4, 9.9.9.9"}, 2, "1.2.3.4:0"}, // a spoofed left entry is ignored
		{[]string{"1.2.3.4", "9.9.9.9"}, 2, "1.2.3.4:0"},         // split across headers
		{[]string{"9.9.9.9"}, 2, "10.0.0.1:5"},                   // too few hops: the connection
		{[]string{"junk, 9.9.9.9"}, 2, "10.0.0.1:5"},
		{[]string{"2001:db8::1, 9.9.9.9"}, 2, "[2001:db8::1]:0"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.1:5"
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := forwardedClient(r, c.n); got != c.want {
			t.Errorf("%v n=%d: %s, want %s", c.xff, c.n, got, c.want)
		}
		r.RemoteAddr = forwardedClient(r, c.n)
		if ip := ClientIP(r); ip == "" {
			t.Errorf("ClientIP empty")
		}
	}
}
