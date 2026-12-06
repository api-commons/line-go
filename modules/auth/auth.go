// Package auth decides who may cross the line: API keys and JWTs. Importing it
// registers the module.
package auth

import (
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type apiKeyConfig struct {
	In      string `yaml:"in"`
	Name    string `yaml:"name"`
	Keys    string `yaml:"keys"`
	Key     string `yaml:"key"`     // the JWK an http(s) keys list must be signed with
	Refresh string `yaml:"refresh"` // how often an http(s) keys list is re-fetched
}

type jwtConfig struct {
	Issuer   string   `yaml:"issuer"`
	Audience string   `yaml:"audience"`
	Scopes   []string `yaml:"scopes"`
}

type config struct {
	APIKey *apiKeyConfig `yaml:"apiKey"`
	JWT    *jwtConfig    `yaml:"jwt"`
}

type keyEntry struct {
	Consumer string `yaml:"consumer"`
	Key      string `yaml:"key"`
	SHA256   string `yaml:"sha256"`
	Plan     string `yaml:"plan"`
}

// planDoc is a plan's limits as a keys document sets them.
type planDoc struct {
	RateLimit *struct {
		Limit  int    `yaml:"limit"`
		Window string `yaml:"window"`
	} `yaml:"rateLimit"`
	Budget *struct {
		Limit  float64 `yaml:"limit"`
		Window string  `yaml:"window"`
	} `yaml:"budget"`
}

type keyList struct {
	keys  []keyEntry
	plans map[string]*line.PlanLimits
}

// verdict is one method's answer: the consumer it accepts, or why not.
type verdict struct {
	consumer          string
	plan              string
	limits            *line.PlanLimits
	insufficientScope bool
}

func init() {
	line.Register("auth", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var c config
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		if c.APIKey == nil && c.JWT == nil {
			return nil, fmt.Errorf("at least one of apiKey or jwt is required")
		}
		var methods []func(*http.Request) verdict
		challenge := ""
		if c.APIKey != nil {
			m, err := apiKeyMethod(s, c.APIKey)
			if err != nil {
				return nil, fmt.Errorf("apiKey: %w", err)
			}
			methods = append(methods, m)
			challenge = fmt.Sprintf(`ApiKey in="%s", name="%s"`, c.APIKey.In, c.APIKey.Name)
		}
		if c.JWT != nil {
			if c.JWT.Issuer == "" {
				return nil, fmt.Errorf("jwt.issuer: required")
			}
			methods = append(methods, jwtMethod(c.JWT))
			challenge = `Bearer realm="line"`
		}
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scopeShort := false
				for _, m := range methods {
					v := m(r)
					if v.consumer != "" {
						r = line.WithConsumer(r, v.consumer)
						if v.plan != "" {
							r = line.WithPlan(r, v.plan)
						}
						if v.limits != nil {
							r = line.WithPlanLimits(r, v.limits)
						}
						next.ServeHTTP(w, r)
						return
					}
					scopeShort = scopeShort || v.insufficientScope
				}
				if scopeShort {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+strings.Join(c.JWT.Scopes, " ")+`"`)
					line.Problem(w, http.StatusForbidden, "Forbidden", "the token lacks a required scope")
					return
				}
				w.Header().Set("WWW-Authenticate", challenge)
				line.Problem(w, http.StatusUnauthorized, "Unauthorized", "a valid credential is required")
			})
		}, nil
	})
}

// loadKeys reads and checks a keys document; one at an http(s) URL with a
// pinned key must carry a valid detached signature.
func loadKeys(c *apiKeyConfig, metered bool) (*keyList, error) {
	raw, err := line.ReadSource(c.Keys)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if c.Key != "" {
		if err := line.VerifySigned(c.Keys, c.Key, raw); err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
	}
	var doc struct {
		Plans map[string]yaml.Node `yaml:"plans"`
		Keys  []keyEntry           `yaml:"keys"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	list := &keyList{keys: doc.Keys, plans: map[string]*line.PlanLimits{}}
	for name, node := range doc.Plans {
		var p planDoc
		if err := line.DecodeStrict(node, &p); err != nil {
			return nil, fmt.Errorf("keys: plans.%s: %w", name, err)
		}
		pl := &line.PlanLimits{Plan: name, ID: fmt.Sprintf("%s|%+v|%+v", name, p.RateLimit, p.Budget)}
		if p.RateLimit != nil {
			w, err := line.Duration(p.RateLimit.Window)
			if err != nil || w == 0 || p.RateLimit.Limit < 1 {
				return nil, fmt.Errorf("keys: plans.%s.rateLimit: a limit of at least 1 and a window like 60s", name)
			}
			pl.Rate = &line.Limit{Name: "plan", Limit: p.RateLimit.Limit, Window: w, Key: "consumer"}
		}
		if p.Budget != nil {
			w, err := line.Duration(p.Budget.Window)
			if err != nil || w == 0 || p.Budget.Limit <= 0 {
				return nil, fmt.Errorf("keys: plans.%s.budget: a positive limit and a window like 24h", name)
			}
			if !metered {
				return nil, fmt.Errorf("keys: plans.%s.budget: a plan budget is spent at the meter's prices, and this line declares no meter", name)
			}
			pl.Budget = &line.Budget{Name: "plan " + pl.ID, Limit: p.Budget.Limit, Window: w, Key: "consumer"}
		}
		if pl.Rate != nil || pl.Budget != nil {
			list.plans[name] = pl
		}
	}
	for i, k := range doc.Keys {
		if k.Consumer == "" || (k.Key == "") == (k.SHA256 == "") {
			return nil, fmt.Errorf("keys[%d]: needs a consumer and exactly one of key or sha256", i)
		}
	}
	return list, nil
}

func apiKeyMethod(s *line.Setup, c *apiKeyConfig) (func(*http.Request) verdict, error) {
	if (c.In != "header" && c.In != "query") || c.Name == "" || c.Keys == "" {
		return nil, fmt.Errorf("needs in (header or query), name and keys")
	}
	remote := strings.HasPrefix(c.Keys, "http://") || strings.HasPrefix(c.Keys, "https://")
	every := 60 * time.Second
	if c.Refresh != "" {
		d, err := time.ParseDuration(c.Refresh)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("refresh: a duration like 60s")
		}
		every = d
	}
	_, metered := s.Config.Modules["meter"]
	first, err := loadKeys(c, metered)
	if err != nil {
		return nil, err
	}
	var list atomic.Pointer[keyList]
	list.Store(first)
	if remote {
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-s.Done:
					return
				case <-t.C:
					if keys, err := loadKeys(c, metered); err != nil {
						log.Printf("line: auth: keeping the last good consumer list: %v", err)
					} else {
						list.Store(keys)
					}
				}
			}
		}()
	}
	return func(r *http.Request) verdict {
		presented := r.Header.Get(c.Name)
		if c.In == "query" {
			presented = r.URL.Query().Get(c.Name)
		}
		if presented == "" {
			return verdict{}
		}
		digest := line.SHA256Hex(presented)
		l := list.Load()
		for _, k := range l.keys {
			if (k.Key != "" && subtle.ConstantTimeCompare([]byte(k.Key), []byte(presented)) == 1) ||
				(k.SHA256 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(k.SHA256)), []byte(digest)) == 1) {
				return verdict{consumer: k.Consumer, plan: k.Plan, limits: l.plans[k.Plan]}
			}
		}
		return verdict{}
	}, nil
}
