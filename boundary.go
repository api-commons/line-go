package line

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

// BoundaryRef names a boundary and, optionally, the key it must be signed with.
type BoundaryRef struct {
	URL string `yaml:"url" json:"url"`
	Key string `yaml:"key" json:"key"`
}

// Limit is one rate limit a boundary adds alongside the line's own.
type Limit struct {
	Name   string
	Limit  int
	Window time.Duration
	Key    string
	Shared *Shared // counted across the boundary, when it names state
}

// Floor is what the boundary chain contributes to a line's modules.
type Floor struct {
	ID, Version string
	Limits      []Limit
	ExtraOTLP   []string // collectors beyond the telemetry module's own
	Budgets     []Budget // spend caps the meter enforces alongside its own
	shared      []*Shared
}

// Budget caps spend per fixed window, globally or per consumer.
type Budget struct {
	Name   string
	Limit  float64
	Window time.Duration
	Key    string
	Shared *Shared
}

// ParseBudget reads a budget block (line.schema.json#/$defs/budget).
func ParseBudget(name string, node yaml.Node) (Budget, error) {
	var b struct {
		Limit  float64 `yaml:"limit"`
		Window string  `yaml:"window"`
		Key    string  `yaml:"key"`
	}
	if err := DecodeStrict(node, &b); err != nil {
		return Budget{}, err
	}
	w, err := Duration(b.Window)
	if err != nil || w == 0 || b.Limit <= 0 {
		return Budget{}, fmt.Errorf("budget: a positive limit and a window are required")
	}
	if b.Key == "" {
		b.Key = "global"
	}
	if b.Key != "global" && b.Key != "consumer" {
		return Budget{}, fmt.Errorf("budget.key: %q must be global or consumer", b.Key)
	}
	return Budget{Name: name, Limit: b.Limit, Window: w, Key: b.Key}, nil
}

type boundaryDoc struct {
	Boundary string        `yaml:"boundary"`
	ID       string        `yaml:"id"`
	Version  string        `yaml:"version"`
	Owner    string        `yaml:"owner"`
	Refresh  string        `yaml:"refresh"`
	Parents  []BoundaryRef `yaml:"parents"`
	State    *struct {
		URL string `yaml:"url"`
	} `yaml:"state"`
	RawFloor map[string]yaml.Node `yaml:"floor"`
	Floor    struct {
		Require                                      []string
		Timeouts, RateLimit, Cors, Telemetry, Budget *yaml.Node
	} `yaml:"-"`
}

type chainLink struct {
	doc *boundaryDoc
	raw []byte
}

// fetchChain fetches, verifies and parses a boundary and all its ancestors, depth first.
func fetchChain(ref BoundaryRef) ([]chainLink, []byte, error) {
	var out []chainLink
	var all bytes.Buffer
	var walk func(ref BoundaryRef, path []string) error
	walk = func(ref BoundaryRef, path []string) error {
		if slices.Contains(path, ref.URL) {
			return fmt.Errorf("boundary %s: parents loop", ref.URL)
		}
		if len(path) >= 8 {
			return fmt.Errorf("boundary %s: chain deeper than 8", ref.URL)
		}
		raw, err := ReadSource(ref.URL)
		if err != nil {
			return fmt.Errorf("boundary %s: %w", ref.URL, err)
		}
		if ref.Key != "" {
			if err := verify(ref, raw); err != nil {
				return fmt.Errorf("boundary %s: %w", ref.URL, err)
			}
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		var d boundaryDoc
		if err := dec.Decode(&d); err != nil {
			return fmt.Errorf("boundary %s: %w", ref.URL, err)
		}
		for k, v := range d.RawFloor {
			v := v
			switch k {
			case "require":
				if err := v.Decode(&d.Floor.Require); err != nil {
					return fmt.Errorf("boundary %s: floor.require: %w", ref.URL, err)
				}
			case "timeouts":
				d.Floor.Timeouts = &v
			case "rateLimit":
				d.Floor.RateLimit = &v
			case "cors":
				d.Floor.Cors = &v
			case "telemetry":
				d.Floor.Telemetry = &v
			case "budget":
				d.Floor.Budget = &v
			default:
				return fmt.Errorf("boundary %s: floor.%s: not a floor setting", ref.URL, k)
			}
		}
		if d.State != nil && d.State.URL == "" {
			return fmt.Errorf("boundary %s: state.url: required", ref.URL)
		}
		if d.Boundary != "0.1" || d.ID == "" || d.Version == "" || d.RawFloor == nil {
			return fmt.Errorf("boundary %s: boundary 0.1, id and version are required", ref.URL)
		}
		for _, r := range d.Floor.Require {
			if !slices.Contains(Order, r) {
				return fmt.Errorf("boundary %s: require: %q is not a module", ref.URL, r)
			}
		}
		out = append(out, chainLink{&d, raw})
		all.Write(raw)
		for _, p := range d.Parents {
			if p.URL == "" {
				return fmt.Errorf("boundary %s: parents: url required", ref.URL)
			}
			if err := walk(p, append(path, ref.URL)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(ref, nil); err != nil {
		return nil, nil, err
	}
	return out, all.Bytes(), nil
}

// VerifySigned checks a document fetched from url against the detached
// ES256 signature at <url>.sig, made by the JWK at key.
func VerifySigned(url, key string, raw []byte) error {
	return verify(BoundaryRef{URL: url, Key: key}, raw)
}

// verify checks the detached ES256 signature at <url>.sig against the pinned JWK.
func verify(ref BoundaryRef, raw []byte) error {
	keyRaw, err := ReadSource(ref.Key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	var jwk struct{ Kty, Crv, X, Y string }
	if err := json.Unmarshal(keyRaw, &jwk); err != nil || jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return errors.New("key: not an EC P-256 JWK")
	}
	x, err1 := base64.RawURLEncoding.DecodeString(jwk.X)
	y, err2 := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err1 != nil || err2 != nil {
		return errors.New("key: bad coordinates")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	sigRaw, err := ReadSource(ref.URL + ".sig")
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(string(bytes.TrimRight(bytes.TrimSpace(sigRaw), "=")))
	if err != nil || len(sig) != 64 {
		return errors.New("signature: not a 64-byte ES256 signature")
	}
	sum := sha256.Sum256(raw)
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("signature: does not verify with the pinned key")
	}
	return nil
}

func toMap(n *yaml.Node) (map[string]any, error) {
	var m map[string]any
	if n == nil {
		return nil, nil
	}
	return m, n.Decode(&m)
}

func toNode(m map[string]any) yaml.Node {
	var n yaml.Node
	_ = n.Encode(m)
	return n
}

func strs(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}

func intersect(a, b []string) []string {
	if slices.Contains(a, "*") {
		return b
	}
	if slices.Contains(b, "*") {
		return a
	}
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func toAny(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// effective combines a line's modules with every floor in the chain.
func effective(c *Config, chain []chainLink) (map[string]yaml.Node, *Floor, error) {
	mods := map[string]yaml.Node{}
	for k, v := range c.Modules {
		mods[k] = v
	}
	floor := &Floor{ID: chain[0].doc.ID, Version: chain[0].doc.Version}
	for i, link := range chain {
		f := link.doc.Floor
		var shared *Shared
		if link.doc.State != nil {
			shared = newShared(link.doc.State.URL, link.doc.ID)
			floor.shared = append(floor.shared, shared)
		}
		for _, r := range f.Require {
			if _, ok := c.Modules[r]; !ok {
				return nil, nil, fmt.Errorf("boundary %s requires modules.%s, which this line does not declare", link.doc.ID, r)
			}
		}
		if f.Timeouts != nil {
			fm, err := toMap(f.Timeouts)
			if err != nil {
				return nil, nil, err
			}
			cur := map[string]any{}
			if n, ok := mods["timeouts"]; ok {
				cur, _ = toMap(&n)
			}
			for k, v := range fm {
				fd, err := Duration(fmt.Sprint(v))
				if err != nil {
					return nil, nil, fmt.Errorf("boundary %s: timeouts.%s: %w", link.doc.ID, k, err)
				}
				if old, ok := cur[k]; ok {
					if od, err := Duration(fmt.Sprint(old)); err == nil && od <= fd {
						continue
					}
				}
				cur[k] = v
			}
			mods["timeouts"] = toNode(cur)
		}
		if f.RateLimit != nil {
			var l struct {
				Limit  int    `yaml:"limit"`
				Window string `yaml:"window"`
				Key    string `yaml:"key"`
			}
			if err := DecodeStrict(*f.RateLimit, &l); err != nil {
				return nil, nil, fmt.Errorf("boundary %s: rateLimit: %w", link.doc.ID, err)
			}
			w, err := Duration(l.Window)
			if err != nil || w == 0 || l.Limit < 1 {
				return nil, nil, fmt.Errorf("boundary %s: rateLimit: limit and window are required", link.doc.ID)
			}
			if l.Key == "" {
				l.Key = "ip"
			}
			name := "boundary"
			if i > 0 {
				name = fmt.Sprintf("boundary-%d", i+1)
			}
			floor.Limits = append(floor.Limits, Limit{name, l.Limit, w, l.Key, shared})
		}
		if f.Budget != nil {
			name := "boundary"
			if i > 0 {
				name = fmt.Sprintf("boundary-%d", i+1)
			}
			b, err := ParseBudget(name, *f.Budget)
			if err != nil {
				return nil, nil, fmt.Errorf("boundary %s: %w", link.doc.ID, err)
			}
			if _, ok := c.Modules["meter"]; !ok {
				return nil, nil, fmt.Errorf("boundary %s sets a budget, which needs modules.meter to count spend; declare meter", link.doc.ID)
			}
			b.Shared = shared
			floor.Budgets = append(floor.Budgets, b)
		}
		if f.Cors != nil {
			fm, err := toMap(f.Cors)
			if err != nil {
				return nil, nil, err
			}
			if n, ok := mods["cors"]; ok {
				cur, _ := toMap(&n)
				cur["origins"] = toAny(intersect(strs(cur["origins"]), strs(fm["origins"])))
				for _, k := range []string{"methods", "headers"} {
					if cur[k] != nil && fm[k] != nil {
						cur[k] = toAny(intersect(strs(cur[k]), strs(fm[k])))
					} else if fm[k] != nil {
						cur[k] = fm[k]
					}
				}
				cur["credentials"] = cur["credentials"] == true && fm["credentials"] == true
				if fm["maxAge"] != nil {
					fd, _ := Duration(fmt.Sprint(fm["maxAge"]))
					od, err := Duration(fmt.Sprint(cur["maxAge"]))
					if cur["maxAge"] == nil || err != nil || fd < od {
						cur["maxAge"] = fm["maxAge"]
					}
				}
				mods["cors"] = toNode(cur)
			} else {
				mods["cors"] = toNode(fm)
			}
		}
		if f.Telemetry != nil {
			fm, err := toMap(f.Telemetry)
			if err != nil {
				return nil, nil, err
			}
			if n, ok := mods["telemetry"]; ok {
				cur, _ := toMap(&n)
				if fm["otlp"] != cur["otlp"] && fm["otlp"] != nil {
					floor.ExtraOTLP = append(floor.ExtraOTLP, fmt.Sprint(fm["otlp"]))
				}
				if cur["signals"] != nil {
					sig := strs(cur["signals"])
					if fm["signals"] == nil {
						sig = []string{"logs", "metrics", "traces"}
					}
					for _, s := range strs(fm["signals"]) {
						if !slices.Contains(sig, s) {
							sig = append(sig, s)
						}
					}
					cur["signals"] = toAny(sig)
				}
				if cur["sampleRate"] != nil {
					a, _ := cur["sampleRate"].(float64)
					b, ok := fm["sampleRate"].(float64)
					if !ok {
						b = 1
					}
					cur["sampleRate"] = max(a, b)
				}
				mods["telemetry"] = toNode(cur)
			} else {
				mods["telemetry"] = toNode(fm)
			}
		}
	}
	return mods, floor, nil
}

// Swap is a handler that can be replaced while the line runs.
type Swap struct{ h atomic.Pointer[http.Handler] }

func (s *Swap) ServeHTTP(w http.ResponseWriter, r *http.Request) { (*s.h.Load()).ServeHTTP(w, r) }
func (s *Swap) set(h http.Handler)                               { s.h.Store(&h) }

func buildChain(c *Config, chain []chainLink, done chan struct{}) (http.Handler, *Options, error) {
	mods, floor, err := effective(c, chain)
	if err != nil {
		return nil, nil, err
	}
	return build(c, mods, floor, done)
}

// Start builds a line's handler. With a boundary it fetches and verifies the
// chain, refusing to start on any failure, and keeps it fresh while the line runs.
func Start(c *Config) (http.Handler, *Options, error) {
	if c.Hub != nil {
		if err := c.Hub.start(); err != nil {
			return nil, nil, err
		}
	}
	h, opts, err := start(c)
	if err != nil {
		return h, opts, err
	}
	if n := c.TrustedProxies; n > 0 {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = forwardedClient(r, n)
			inner.ServeHTTP(w, r)
		})
	}
	if c.Health == "" {
		return h, opts, nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == c.Health && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !r.URL.IsAbs() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				w.Write([]byte(`{"status":"ok"}`))
			}
			return
		}
		h.ServeHTTP(w, r)
	}), opts, nil
}

func start(c *Config) (http.Handler, *Options, error) {
	if c.Boundary == nil {
		return Build(c)
	}
	chain, all, err := fetchChain(*c.Boundary)
	if err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	h, opts, err := buildChain(c, chain, done)
	if err != nil {
		return nil, nil, err
	}
	refresh := 60 * time.Second
	if d, err := Duration(chain[0].doc.Refresh); err == nil && d > 0 {
		refresh = d
	}
	s := &Swap{}
	s.set(h)
	go func() {
		for {
			time.Sleep(refresh)
			next, nextAll, err := fetchChain(*c.Boundary)
			if err == nil && bytes.Equal(nextAll, all) {
				continue
			}
			var nh http.Handler
			nextDone := make(chan struct{})
			if err == nil {
				nh, _, err = buildChain(c, next, nextDone)
			}
			if err != nil {
				close(nextDone)
				log.Printf("line: boundary refresh failed, keeping version %s: %v", chain[0].doc.Version, err)
				continue
			}
			s.set(nh)
			close(done)
			done = nextDone
			chain, all = next, nextAll
			if d, err := Duration(chain[0].doc.Refresh); err == nil && d > 0 {
				refresh = d
			}
			log.Printf("line: boundary now at version %s", chain[0].doc.Version)
		}
	}()
	return s, opts, nil
}
