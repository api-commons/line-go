// Package ratelimit counts requests in fixed windows and sends the IETF
// RateLimit headers. Importing it registers the module.
package ratelimit

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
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

func init() {
	line.Register("rateLimit", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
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
		if c.Key != "ip" && c.Key != "consumer" && c.Key != "global" {
			return nil, fmt.Errorf("key: %q must be ip, consumer or global", c.Key)
		}
		var mu sync.Mutex
		windows := map[string]*window{}
		policy := fmt.Sprintf(`"default";q=%d;w=%d`, c.Limit, int(length.Seconds()))
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				key := "global"
				switch c.Key {
				case "ip":
					key = "ip:" + line.ClientIP(r)
				case "consumer":
					if id := line.Consumer(r); id != "" {
						key = "consumer:" + id
					} else {
						key = "ip:" + line.ClientIP(r)
					}
				}
				now := time.Now()
				mu.Lock()
				win := windows[key]
				if win == nil || now.Sub(win.start) >= length {
					win = &window{start: now}
					windows[key] = win
				}
				win.count++
				count, reset := win.count, win.start.Add(length).Sub(now)
				mu.Unlock()
				t := int(math.Ceil(reset.Seconds()))
				remaining := max(c.Limit-count, 0)
				h := w.Header()
				h.Set("RateLimit-Policy", policy)
				h.Set("RateLimit", fmt.Sprintf(`"default";r=%d;t=%d`, remaining, t))
				if count > c.Limit {
					h.Set("Retry-After", strconv.Itoa(t))
					line.Problem(w, http.StatusTooManyRequests, "Too Many Requests", fmt.Sprintf("limit of %d per %s reached", c.Limit, c.Window))
					return
				}
				next.ServeHTTP(w, r)
			})
		}, nil
	})
}
