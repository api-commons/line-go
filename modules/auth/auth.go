// Package auth decides who may cross the line: API keys and JWTs. Importing it
// registers the module.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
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
	Issuer   string    `yaml:"issuer"`
	Audience yaml.Node `yaml:"audience"`
	// ResourceMetadata is the RFC 9728 protected-resource metadata URL a 401 or
	// insufficient_scope 403 points clients to, so they can find the authorization server.
	ResourceMetadata string `yaml:"resourceMetadata"`
	Audiences        []struct {
		Prefix           string    `yaml:"prefix"`
		Audience         yaml.Node `yaml:"audience"`
		ResourceMetadata string    `yaml:"resourceMetadata"`
		audience         []string
	} `yaml:"audiences"`
	Scopes []string `yaml:"scopes"`
	Plan   *struct {
		Claim     string   `yaml:"claim"`
		Scope     string   `yaml:"scope"`
		Values    []string `yaml:"values"`
		Otherwise string   `yaml:"otherwise"`
	} `yaml:"plan"`
	audience []string
}

type anonymousConfig struct {
	Consumer string `yaml:"consumer"`
	Plan     string `yaml:"plan"`
	// PerClient counts the anonymous plan's limits per client address (see the
	// line's trustedProxies), so one busy caller cannot spend everyone's allowance.
	PerClient bool `yaml:"perClient"`
	Origins   []struct {
		Origin string `yaml:"origin"`
		Plan   string `yaml:"plan"`
	} `yaml:"origins"`
}

type config struct {
	APIKey    *apiKeyConfig    `yaml:"apiKey"`
	JWT       *jwtConfig       `yaml:"jwt"`
	Anonymous *anonymousConfig `yaml:"anonymous"`
	Identity  *struct {
		Secret string `yaml:"secret"`
	} `yaml:"identity"`
}

// strs reads a string or a list of strings.
func strs(n yaml.Node, where string) ([]string, error) {
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.ScalarNode:
		return []string{n.Value}, nil
	}
	var l []string
	if err := n.Decode(&l); err != nil || len(l) == 0 {
		return nil, fmt.Errorf("%s: a string or a list of strings", where)
	}
	return l, nil
}

type keyEntry struct {
	Consumer string `yaml:"consumer"`
	Key      string `yaml:"key"`
	SHA256   string `yaml:"sha256"`
	Plan     string `yaml:"plan"`
}

// planDoc is a plan's limits as a keys document sets them.
type rate struct {
	Limit  int    `yaml:"limit"`
	Window string `yaml:"window"`
}

type planDoc struct {
	RateLimit yaml.Node `yaml:"rateLimit"`
	Budget    *struct {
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
		if c.APIKey == nil && c.JWT == nil && c.Anonymous == nil {
			return nil, fmt.Errorf("at least one of apiKey, jwt or anonymous is required")
		}
		var methods []func(*http.Request) verdict
		plans := func(string) *line.PlanLimits { return nil }
		challenge := ""
		if c.APIKey != nil {
			m, p, err := apiKeyMethod(s, c.APIKey)
			if err != nil {
				return nil, fmt.Errorf("apiKey: %w", err)
			}
			methods, plans = append(methods, m), p
			challenge = fmt.Sprintf(`ApiKey in="%s", name="%s"`, c.APIKey.In, c.APIKey.Name)
		}
		if c.JWT != nil {
			if c.JWT.Issuer == "" {
				return nil, fmt.Errorf("jwt.issuer: required")
			}
			var err error
			if c.JWT.audience, err = strs(c.JWT.Audience, "jwt.audience"); err != nil {
				return nil, err
			}
			for i := range c.JWT.Audiences {
				a := &c.JWT.Audiences[i]
				if !strings.HasPrefix(a.Prefix, "/") {
					return nil, fmt.Errorf("jwt.audiences[%d].prefix: a path starting with /", i)
				}
				if a.audience, err = strs(a.Audience, fmt.Sprintf("jwt.audiences[%d].audience", i)); err != nil || len(a.audience) == 0 {
					return nil, fmt.Errorf("jwt.audiences[%d].audience: a string or a list of strings", i)
				}
			}
			if c.JWT.Plan != nil && c.JWT.Plan.Claim == "" {
				return nil, fmt.Errorf("jwt.plan.claim: required")
			}
			methods = append(methods, jwtMethod(c.JWT, plans))
			challenge = `Bearer realm="line"`
		}
		if a := c.Anonymous; a != nil {
			m, err := anonymousMethod(a, c, plans)
			if err != nil {
				return nil, fmt.Errorf("anonymous: %w", err)
			}
			methods = append(methods, m)
		}
		var secret []byte
		if c.Identity != nil {
			var err error
			if secret, err = readSecret(c.Identity.Secret); err != nil {
				return nil, fmt.Errorf("identity.secret: %w", err)
			}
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
						if secret != nil {
							sign(r, secret, v.consumer, v.plan)
						}
						next.ServeHTTP(w, r)
						return
					}
					scopeShort = scopeShort || v.insufficientScope
				}
				if scopeShort {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+strings.Join(c.JWT.Scopes, " ")+`"`+c.JWT.metadataParam(r.URL.Path))
					line.Problem(w, http.StatusForbidden, "Forbidden", "the token lacks a required scope")
					return
				}
				if c.JWT != nil {
					// RFC 6750 3.1: error="invalid_token" only when a credential was sent.
					ch := challenge
					if presented(r, c.APIKey) {
						ch += `, error="invalid_token"`
					}
					w.Header().Set("WWW-Authenticate", ch+c.JWT.metadataParam(r.URL.Path))
				} else if challenge != "" {
					w.Header().Set("WWW-Authenticate", challenge)
				}
				line.Problem(w, http.StatusUnauthorized, "Unauthorized", "a valid credential is required")
			})
		}, nil
	})
}

// sign tells the upstream who crossed the line (MODULES.md#auth, identity).
func sign(r *http.Request, secret []byte, consumer, plan string) {
	h := r.Header
	h.Del("Line-Consumer")
	h.Del("Line-Plan")
	t := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(t + "." + consumer + "." + plan))
	h.Set("Line-Consumer", consumer)
	if plan != "" {
		h.Set("Line-Plan", plan)
	}
	h.Set("Line-Identity", "t="+t+",v1="+hex.EncodeToString(mac.Sum(nil)))
}

func readSecret(src string) ([]byte, error) {
	var v string
	switch {
	case strings.HasPrefix(src, "env:"):
		v = os.Getenv(strings.TrimPrefix(src, "env:"))
	case strings.HasPrefix(src, "file:"):
		raw, err := line.ReadSource(src)
		if err != nil {
			return nil, err
		}
		v = strings.TrimSpace(string(raw))
	default:
		return nil, fmt.Errorf("env:NAME or a file: URL")
	}
	if v == "" {
		return nil, fmt.Errorf("%s is missing or empty", src)
	}
	return []byte(v), nil
}

// anonymousMethod lets a request that presents no credential through as one
// consumer, on the plan its origin picks.
func anonymousMethod(a *anonymousConfig, c config, plans func(string) *line.PlanLimits) (func(*http.Request) verdict, error) {
	if a.Plan == "" {
		return nil, fmt.Errorf("plan: required")
	}
	consumer := a.Consumer
	if consumer == "" {
		consumer = "anonymous"
	}
	type match struct {
		scheme, host string
		sub          bool
		plan         string
	}
	var ms []match
	for i, o := range a.Origins {
		u, err := url.Parse(o.Origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || o.Plan == "" {
			return nil, fmt.Errorf("origins[%d]: {origin: an http(s) origin, plan}", i)
		}
		host, sub := strings.CutPrefix(strings.ToLower(u.Host), "*.")
		ms = append(ms, match{u.Scheme, host, sub, o.Plan})
	}
	presented := func(r *http.Request) bool {
		if r.Header.Get("Authorization") != "" {
			return true
		}
		if k := c.APIKey; k != nil {
			if k.In == "query" {
				return r.URL.Query().Get(k.Name) != ""
			}
			return r.Header.Get(k.Name) != ""
		}
		return false
	}
	return func(r *http.Request) verdict {
		if presented(r) {
			return verdict{}
		}
		plan := a.Plan
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = r.Header.Get("Referer")
		}
		if u, err := url.Parse(origin); err == nil && u.Host != "" {
			host := strings.ToLower(u.Host)
			for _, m := range ms {
				if u.Scheme == m.scheme && ((!m.sub && host == m.host) || (m.sub && strings.HasSuffix(host, "."+m.host))) {
					plan = m.plan
					break
				}
			}
		}
		limits := plans(plan)
		if a.PerClient && limits != nil {
			l := *limits
			l.PerClient = true
			limits = &l
		}
		return verdict{consumer: consumer, plan: plan, limits: limits}
	}, nil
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
		pl := &line.PlanLimits{Plan: name}
		var rates []rate
		switch p.RateLimit.Kind {
		case 0:
		case yaml.SequenceNode:
			for _, item := range p.RateLimit.Content {
				var one rate
				if err := line.DecodeStrict(*item, &one); err != nil {
					return nil, fmt.Errorf("keys: plans.%s.rateLimit: %w", name, err)
				}
				rates = append(rates, one)
			}
			if len(rates) == 0 {
				return nil, fmt.Errorf("keys: plans.%s.rateLimit: {limit, window} or a list of them", name)
			}
		default:
			var one rate
			if err := line.DecodeStrict(p.RateLimit, &one); err != nil {
				return nil, fmt.Errorf("keys: plans.%s.rateLimit: %w", name, err)
			}
			rates = []rate{one}
		}
		seen := map[time.Duration]bool{}
		for _, rl := range rates {
			w, err := line.Duration(rl.Window)
			if seen[w] {
				return nil, fmt.Errorf("keys: plans.%s.rateLimit: two limits with the window %s", name, rl.Window)
			}
			seen[w] = true
			if err != nil || w == 0 || rl.Limit < 1 {
				return nil, fmt.Errorf("keys: plans.%s.rateLimit: a limit of at least 1 and a window like 60s", name)
			}
			n := "plan"
			if len(rates) > 1 {
				n = "plan-" + rl.Window
			}
			pl.Rates = append(pl.Rates, &line.Limit{Name: n, Limit: rl.Limit, Window: w, Key: "consumer"})
		}
		pl.ID = fmt.Sprintf("%s|%+v|%+v", name, rates, p.Budget)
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
		if len(pl.Rates) > 0 || pl.Budget != nil {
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

func apiKeyMethod(s *line.Setup, c *apiKeyConfig) (func(*http.Request) verdict, func(string) *line.PlanLimits, error) {
	if (c.In != "header" && c.In != "query") || c.Name == "" || c.Keys == "" {
		return nil, nil, fmt.Errorf("needs in (header or query), name and keys")
	}
	remote := strings.HasPrefix(c.Keys, "http://") || strings.HasPrefix(c.Keys, "https://")
	every := 60 * time.Second
	if c.Refresh != "" {
		d, err := time.ParseDuration(c.Refresh)
		if err != nil || d <= 0 {
			return nil, nil, fmt.Errorf("refresh: a duration like 60s")
		}
		every = d
	}
	_, metered := s.Config.Modules["meter"]
	first, err := loadKeys(c, metered)
	if err != nil {
		return nil, nil, err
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
	}, func(plan string) *line.PlanLimits { return list.Load().plans[plan] }, nil
}

// presented reports whether the request carried a credential this line reads.
func presented(r *http.Request, k *apiKeyConfig) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	if k == nil {
		return false
	}
	if k.In == "query" {
		return r.URL.Query().Get(k.Name) != ""
	}
	return r.Header.Get(k.Name) != ""
}
