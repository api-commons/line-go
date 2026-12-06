// Package cors answers cross-origin requests at the line. Importing it registers the module.
package cors

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type config struct {
	Origins     []string `yaml:"origins"`
	Methods     []string `yaml:"methods"`
	Headers     []string `yaml:"headers"`
	Credentials bool     `yaml:"credentials"`
	MaxAge      string   `yaml:"maxAge"`
}

func init() {
	line.Register("cors", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var c config
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		if len(c.Origins) == 0 {
			return nil, fmt.Errorf("origins: at least one is required")
		}
		maxAge, err := line.Duration(c.MaxAge)
		if err != nil {
			return nil, err
		}
		methods := c.Methods
		if len(methods) == 0 {
			methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
		}
		wildcard := slices.Contains(c.Origins, "*")
		allowed := func(origin string) bool { return wildcard || slices.Contains(c.Origins, origin) }
		allowOrigin := func(h http.Header, origin string) {
			if wildcard && !c.Credentials {
				h.Set("Access-Control-Allow-Origin", "*")
			} else {
				h.Set("Access-Control-Allow-Origin", origin)
			}
			if c.Credentials {
				h.Set("Access-Control-Allow-Credentials", "true")
			}
			h.Add("Vary", "Origin")
		}
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				origin := r.Header.Get("Origin")
				if origin == "" {
					next.ServeHTTP(w, r)
					return
				}
				if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
					if !allowed(origin) {
						line.Problem(w, http.StatusForbidden, "Forbidden", "origin "+origin+" is not allowed")
						return
					}
					h := w.Header()
					allowOrigin(h, origin)
					h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
					if len(c.Headers) > 0 {
						h.Set("Access-Control-Allow-Headers", strings.Join(c.Headers, ", "))
					} else if req := r.Header.Get("Access-Control-Request-Headers"); req != "" {
						h.Set("Access-Control-Allow-Headers", req)
					}
					if maxAge > 0 {
						h.Set("Access-Control-Max-Age", fmt.Sprint(int(maxAge.Seconds())))
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if allowed(origin) {
					allowOrigin(w.Header(), origin)
				}
				next.ServeHTTP(w, r)
			})
		}, nil
	})
}
