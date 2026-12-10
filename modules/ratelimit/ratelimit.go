// Package ratelimit counts requests in fixed windows and sends the IETF
// RateLimit headers. Importing it registers the module.
//
// A line's own limit is named "default"; limits from its boundary chain
// ("boundary", "boundary-2", ...) count alongside it, and any one can refuse.
package ratelimit

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type config struct {
	Limit  int    `yaml:"limit"`
	Window string `yaml:"window"`
	Key    string `yaml:"key"`
}

type window struct {
	start time.Time
	count int
}

type counter struct {
	line.Limit
	mu      sync.Mutex
	windows map[string]*window
	swept   time.Time
}

// sweep drops windows that are over, at most once a window, so a line that
// sees many clients or consumers does not keep every one it ever saw.
// It reports how many windows are still open. Callers hold c.mu.
func (c *counter) sweep(now time.Time) int {
	if now.Sub(c.swept) >= c.Window {
		for k, w := range c.windows {
			if now.Sub(w.start) >= c.Window {
				delete(c.windows, k)
			}
		}
		c.swept = now
	}
	return len(c.windows)
}

func (c *counter) key(r *http.Request) string {
	switch c.Key {
	case "ip":
		return "ip:" + line.ClientIP(r)
	case "consumer":
		if p := line.PlanLimitsOf(r); p != nil && p.PerClient {
			return "ip:" + line.ClientIP(r)
		}
		if id := line.Consumer(r); id != "" {
			return "consumer:" + id
		}
		return "ip:" + line.ClientIP(r)
	}
	return "global"
}

// hit counts one request and returns the count and the seconds until reset.
// A shared limit counts across its boundary, in clock-aligned windows.
func (c *counter) hit(r *http.Request, now time.Time) (count, t int) {
	k := c.key(r)
	if c.Shared != nil {
		start := line.Window(now, c.Window)
		n := c.Shared.Add("rateLimit/"+c.Name+"/"+k, c.Window, start, 1)
		return int(math.Round(n)), int(math.Ceil(time.Unix(start, 0).Add(c.Window).Sub(now).Seconds()))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	win := c.windows[k]
	if win == nil || now.Sub(win.start) >= c.Window {
		win = &window{start: now}
		c.windows[k] = win
	}
	win.count++
	return win.count, int(math.Ceil(win.start.Add(c.Window).Sub(now).Seconds()))
}

func init() {
	line.Register("rateLimit", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var counters []*counter
		if node.Kind != 0 {
			c := config{Key: "ip"}
			if err := line.DecodeStrict(node, &c); err != nil {
				return nil, err
			}
			if c.Limit < 1 {
				return nil, fmt.Errorf("limit: must be at least 1")
			}
			length, err := line.Duration(c.Window)
			if err != nil || length == 0 {
				return nil, fmt.Errorf("window: required duration")
			}
			counters = append(counters, &counter{Limit: line.Limit{Name: "default", Limit: c.Limit, Window: length, Key: c.Key}})
		}
		if s.Boundary != nil {
			for _, l := range s.Boundary.Limits {
				counters = append(counters, &counter{Limit: l})
			}
		}
		var policies []string
		for _, c := range counters {
			if c.Key != "ip" && c.Key != "consumer" && c.Key != "global" {
				return nil, fmt.Errorf("key: %q must be ip, consumer or global", c.Key)
			}
			c.windows = map[string]*window{}
			policies = append(policies, fmt.Sprintf(`"%s";q=%d;w=%d`, c.Name, c.Limit.Limit, int(c.Window.Seconds())))
		}
		policy := strings.Join(policies, ", ")
		var planMu sync.Mutex
		plans := map[string][]*counter{} // plan limits, by plan and settings
		planCounters := func(p *line.PlanLimits) []*counter {
			planMu.Lock()
			defer planMu.Unlock()
			for id, pcs := range plans { // settings replaced by a refresh, once their windows are over
				if id != p.ID {
					open := 0
					for _, pc := range pcs {
						pc.mu.Lock()
						open += pc.sweep(time.Now())
						pc.mu.Unlock()
					}
					if open == 0 {
						delete(plans, id)
					}
				}
			}
			cs := plans[p.ID]
			if cs == nil {
				for _, l := range p.Rates {
					cs = append(cs, &counter{Limit: *l, windows: map[string]*window{}})
				}
				plans[p.ID] = cs
			}
			return cs
		}
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now()
				var states []string
				var over *counter
				retry := 0
				all, pol := counters, policy
				if p := line.PlanLimitsOf(r); p != nil && len(p.Rates) > 0 {
					all = counters[:len(counters):len(counters)]
					for _, pc := range planCounters(p) {
						all = append(all, pc)
						pol += fmt.Sprintf(`, "%s";q=%d;w=%d`, pc.Name, pc.Limit.Limit, int(pc.Window.Seconds()))
					}
					pol = strings.TrimPrefix(pol, ", ")
				}
				if len(all) == 0 {
					next.ServeHTTP(w, r)
					return
				}
				for _, c := range all {
					count, t := c.hit(r, now)
					states = append(states, fmt.Sprintf(`"%s";r=%d;t=%d`, c.Name, max(c.Limit.Limit-count, 0), t))
					if count > c.Limit.Limit {
						if over == nil {
							over = c
						}
						retry = max(retry, t)
					}
				}
				h := w.Header()
				h.Set("RateLimit-Policy", pol)
				h.Set("RateLimit", strings.Join(states, ", "))
				if over != nil {
					h.Set("Retry-After", strconv.Itoa(retry))
					line.Problem(w, http.StatusTooManyRequests, "Too Many Requests",
						fmt.Sprintf("%s limit of %d per %s reached", over.Name, over.Limit.Limit, over.Window))
					return
				}
				next.ServeHTTP(w, r)
			})
		}, nil
	})
}
