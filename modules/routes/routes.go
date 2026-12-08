// Package routes sends paths to other upstreams, or admits only the
// operations of an OpenAPI. Importing it registers the module.
package routes

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type rule struct {
	Prefix      string `yaml:"prefix"`
	Upstream    string `yaml:"upstream"`
	StripPrefix bool   `yaml:"stripPrefix"`
	target      *url.URL
}

type config struct {
	OpenAPI   string `yaml:"openapi"`
	Overlay   string `yaml:"overlay"`
	Unmatched string `yaml:"unmatched"`
	Rules     []rule `yaml:"rules"`
}

type operation struct {
	segments []string
	methods  map[string]string // lowercase method -> operationId ("" when none)
}

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true, "query": true}

func init() {
	line.Register("routes", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var c config
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		if c.Unmatched != "" && c.Unmatched != "reject" && c.Unmatched != "pass" {
			return nil, fmt.Errorf("unmatched: reject or pass, not %q", c.Unmatched)
		}
		if c.Overlay != "" {
			return nil, fmt.Errorf("overlay: not provided by this build")
		}
		for i := range c.Rules {
			r := &c.Rules[i]
			u, err := url.Parse(r.Upstream)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.HasPrefix(r.Prefix, "/") {
				return nil, fmt.Errorf("rules[%d]: needs a /prefix and an http(s) upstream", i)
			}
			r.target = u
		}
		sort.SliceStable(c.Rules, func(i, j int) bool { return len(c.Rules[i].Prefix) > len(c.Rules[j].Prefix) })
		if len(c.Rules) > 0 {
			s.Options.Target = func(r *http.Request) (*url.URL, string) {
				path := r.URL.EscapedPath()
				for _, rl := range c.Rules {
					if path == rl.Prefix || strings.HasPrefix(path, strings.TrimSuffix(rl.Prefix, "/")+"/") {
						if rl.StripPrefix {
							path = "/" + strings.TrimPrefix(strings.TrimPrefix(path, strings.TrimSuffix(rl.Prefix, "/")), "/")
						}
						return rl.target, path
					}
				}
				up, _ := url.Parse(s.Config.Upstream)
				return up, path
			}
		}
		if c.OpenAPI == "" {
			return nil, nil
		}
		ops, err := loadOpenAPI(c.OpenAPI)
		if err != nil {
			return nil, fmt.Errorf("openapi: %w", err)
		}
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				segs := split(r.URL.Path)
				found := false
				for _, op := range ops {
					if matches(op.segments, segs) {
						found = true
						if id, ok := op.methods[strings.ToLower(r.Method)]; ok {
							if id != "" {
								r = line.WithOperation(r, id)
							}
							next.ServeHTTP(w, r)
							return
						}
					}
				}
				if c.Unmatched == "pass" {
					next.ServeHTTP(w, r)
					return
				}
				if found {
					line.Problem(w, http.StatusMethodNotAllowed, "Method Not Allowed", r.Method+" is not an operation on "+r.URL.Path)
					return
				}
				line.Problem(w, http.StatusNotFound, "Not Found", r.URL.Path+" is not in this API")
			})
		}, nil
	})
}

func loadOpenAPI(uri string) ([]operation, error) {
	raw, err := line.ReadSource(uri)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Servers []struct {
			URL       string `yaml:"url"`
			Variables map[string]struct {
				Default string `yaml:"default"`
			} `yaml:"variables"`
		} `yaml:"servers"`
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("no paths")
	}
	// Paths are relative to the server: the first server's path prefixes them all.
	base := ""
	if len(doc.Servers) > 0 {
		u := doc.Servers[0].URL
		for name, v := range doc.Servers[0].Variables {
			u = strings.ReplaceAll(u, "{"+name+"}", v.Default)
		}
		if i := strings.Index(u, "://"); i >= 0 {
			u = u[i+3:]
			if j := strings.Index(u, "/"); j >= 0 {
				u = u[j:]
			} else {
				u = ""
			}
		}
		if i := strings.IndexAny(u, "?#"); i >= 0 {
			u = u[:i]
		}
		base = strings.TrimSuffix(u, "/")
	}
	var ops []operation
	for path, item := range doc.Paths {
		op := operation{segments: split(base + "/" + strings.TrimPrefix(path, "/")), methods: map[string]string{}}
		for m, v := range item {
			if httpMethods[strings.ToLower(m)] {
				id := ""
				if o, ok := v.(map[string]any); ok {
					id, _ = o["operationId"].(string)
				}
				op.methods[strings.ToLower(m)] = id
			}
		}
		ops = append(ops, op)
	}
	return ops, nil
}

func split(p string) []string { return strings.Split(strings.Trim(p, "/"), "/") }

func matches(template, path []string) bool {
	if len(template) != len(path) {
		return false
	}
	for i, t := range template {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			if path[i] == "" {
				return false
			}
		} else if t != path[i] {
			return false
		}
	}
	return true
}
