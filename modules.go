package line

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Order is the order modules apply in, outermost first (MODULES.md).
var Order = []string{"telemetry", "cors", "auth", "rateLimit", "routes", "meter", "timeouts"}

// Middleware wraps a handler with one capability.
type Middleware func(http.Handler) http.Handler

// Setup is what a module receives when the line starts. A module may adjust
// the core proxy's Options and may return a Middleware (or nil).
type Setup struct {
	Config  *Config
	Options *Options
	// Boundary is the floor this line enforces, or nil (BOUNDARIES.md).
	Boundary *Floor
	// Done is closed when this build is replaced by a boundary refresh.
	// Modules that run background work stop it then.
	Done chan struct{}
	// Endpoints are paths the line answers itself, for GET from loopback
	// clients only (e.g. meter's usage). Anything else is proxied as usual.
	Endpoints map[string]http.Handler
	// Metrics are extra OTLP metric objects other modules contribute to
	// telemetry's metrics export; each is called at every export.
	Metrics []func() []map[string]any
	// InForce is every module this build runs, in order: declared by the
	// line or applied by its boundary.
	InForce []string
}

// Factory builds a module from its configuration block. It returns an error
// for any setting it cannot honor, and the line refuses to start.
type Factory func(s *Setup, node yaml.Node) (Middleware, error)

var modules = map[string]Factory{}

// Register makes a module available under its name in line.schema.json.
// Module packages call it from init, so a binary has exactly the modules it imports.
func Register(name string, f Factory) { modules[name] = f }

// Options are the settings of the core proxy that modules may change.
type Options struct {
	ConnectTimeout        time.Duration
	ResponseHeaderTimeout time.Duration
	IdleTimeout           time.Duration
	// Target picks where a reverse-mode request goes: the base URL and the
	// escaped path to append to it. nil means the line's upstream and the request path.
	Target func(r *http.Request) (*url.URL, string)
}

// Build validates nothing new; it runs each declared module's factory in
// order and returns the full handler plus the options the server needs.
func Build(c *Config) (http.Handler, *Options, error) {
	return build(c, c.Modules, nil, make(chan struct{}))
}

func build(c *Config, mods map[string]yaml.Node, floor *Floor, done chan struct{}) (http.Handler, *Options, error) {
	opts := &Options{}
	setup := &Setup{Config: c, Options: opts, Boundary: floor, Done: done, Endpoints: map[string]http.Handler{}}
	for _, name := range Order {
		if _, ok := mods[name]; ok || implied(name, mods, floor) {
			setup.InForce = append(setup.InForce, name)
		}
	}
	if floor != nil {
		for _, sh := range floor.shared {
			go sh.loop(done)
		}
	}
	var chain []Middleware
	for _, name := range Order {
		node, ok := mods[name]
		if !ok && !implied(name, mods, floor) {
			continue
		}
		if !Provided(name) {
			return nil, nil, fmt.Errorf("modules.%s: %w", name, missing(name))
		}
		mw, err := modules[name](setup, node)
		if err != nil {
			return nil, nil, fmt.Errorf("modules.%s: %w", name, err)
		}
		if mw != nil {
			chain = append(chain, mw)
		}
	}
	h := Handler(c, opts)
	for i := len(chain) - 1; i >= 0; i-- {
		h = chain[i](h)
	}
	if len(setup.Endpoints) > 0 {
		proxied := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if e, ok := setup.Endpoints[r.URL.Path]; ok && r.Method == http.MethodGet && !r.URL.IsAbs() && isLoopback(ClientIP(r)) {
				e.ServeHTTP(w, r)
				return
			}
			proxied.ServeHTTP(w, r)
		})
	}
	return h, opts, nil
}

// implied is whether a module the line did not declare runs anyway: rateLimit
// does when a boundary sets limits, or when API keys may carry plan limits.
func implied(name string, mods map[string]yaml.Node, floor *Floor) bool {
	if name != "rateLimit" {
		return false
	}
	if floor != nil && len(floor.Limits) > 0 {
		return true
	}
	if auth, ok := mods["auth"]; ok {
		var c struct {
			APIKey any `yaml:"apiKey"`
		}
		return auth.Decode(&c) == nil && c.APIKey != nil
	}
	return false
}

// DecodeStrict decodes a module's configuration block, refusing unknown keys.
func DecodeStrict(node yaml.Node, v any) error {
	raw, err := yaml.Marshal(&node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// Duration parses a Line duration (250ms, 30s, 5m, 1h).
func Duration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a duration", s)
	}
	return d, nil
}

// ReadSource reads a file: or http(s): URL named in a configuration.
func ReadSource(uri string) ([]byte, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "file":
		return os.ReadFile(u.Path)
	case "http", "https":
		client := &http.Client{Timeout: 10 * time.Second}
		req, err := http.NewRequest(http.MethodGet, uri, nil)
		if err != nil {
			return nil, err
		}
		AuthorizeHub(req)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: HTTP %d", uri, resp.StatusCode)
		}
		return io.ReadAll(resp.Body)
	}
	return nil, fmt.Errorf("%s: unsupported scheme", uri)
}

// SHA256Hex is the lowercase hex SHA-256 of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type ctxKey int

const (
	consumerKey ctxKey = iota
	operationKey
	planKey
	planLimitsKey
)

// WithOperation records the operation routes matched (an OpenAPI operationId).
func WithOperation(r *http.Request, op string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), operationKey, op))
}

// Operation is the operation routes matched for a request, or "".
func Operation(r *http.Request) string {
	s, _ := r.Context().Value(operationKey).(string)
	return s
}

func isLoopback(ip string) bool {
	return ip == "::1" || strings.HasPrefix(ip, "127.")
}

// WithConsumer records the identity auth established for a request.
func WithConsumer(r *http.Request, consumer string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), consumerKey, consumer))
}

// WithPlan records the plan of the consumer auth established.
func WithPlan(r *http.Request, plan string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), planKey, plan))
}

// Plan is the plan of the consumer auth established, or "".
func Plan(r *http.Request) string {
	s, _ := r.Context().Value(planKey).(string)
	return s
}

// PlanLimits are the limits a consumer's plan sets (MODULES.md#auth, plan
// limits): a rate limit and a spend budget, each counted per consumer.
type PlanLimits struct {
	Plan   string
	Rates  []*Limit // Name "plan" (or "plan-<window>" when several), Key "consumer"
	Budget *Budget  // Key "consumer"
	ID     string   // the plan and its settings: changed settings count afresh
	// PerClient counts the plan's limits per client address, not per consumer: for
	// the one consumer every keyless caller shares (auth.anonymous.perClient).
	PerClient bool
}

// WithPlanLimits records the limits of the plan auth found for a request.
func WithPlanLimits(r *http.Request, p *PlanLimits) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), planLimitsKey, p))
}

// PlanLimitsOf is the plan limits auth found for a request, or nil.
func PlanLimitsOf(r *http.Request) *PlanLimits {
	p, _ := r.Context().Value(planLimitsKey).(*PlanLimits)
	return p
}

// Consumer is the identity auth established for a request, or "".
func Consumer(r *http.Request) string {
	s, _ := r.Context().Value(consumerKey).(string)
	return s
}

// forwardedClient is the client's address as n trusted proxies recorded it in
// X-Forwarded-For (as host:0), or the connection's address when they did not.
func forwardedClient(r *http.Request, n int) string {
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, h := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(h))
		}
	}
	if len(hops) < n {
		return r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(hops[len(hops)-n], "[]"))
	if ip == nil {
		return r.RemoteAddr
	}
	return net.JoinHostPort(ip.String(), "0")
}

// ClientIP is the address the request came from (see Config.TrustedProxies).
func ClientIP(r *http.Request) string {
	i := strings.LastIndex(r.RemoteAddr, ":")
	if i < 0 {
		return r.RemoteAddr
	}
	return strings.Trim(r.RemoteAddr[:i], "[]")
}
