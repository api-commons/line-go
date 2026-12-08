package line

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Issue is one reason a line would refuse to start, located and actionable.
type Issue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

// Issues is every reason at once; it is the error Load and Check return.
type Issues []Issue

func (is Issues) Error() string {
	parts := make([]string, len(is))
	for i, e := range is {
		if e.Path == "" {
			parts[i] = e.Message
		} else {
			parts[i] = e.Path + ": " + e.Message
		}
	}
	return strings.Join(parts, "; ")
}

var settings = "line, name, mode, listen, upstream, boundary and modules"

func fixFor(path, msg string) string {
	switch {
	case path == "line":
		return `set line: "0.1"`
	case path == "mode":
		return "set mode to reverse (the line stands in front of an API) or forward (it carries your application's calls out)"
	case path == "listen":
		return `set listen to host:port, for example ":8080"`
	case path == "upstream" && strings.Contains(msg, "forward"):
		return "remove upstream: a forward line has none, clients name where they are going"
	case path == "upstream":
		return "set upstream to the http(s) URL of the API this line stands in front of"
	case path == "modules":
		names := make([]string, 0, len(modules))
		for n := range modules {
			names = append(names, n)
		}
		sort.Strings(names)
		return "remove it, use a module this build provides (" + strings.Join(names, ", ") + "), or run `line build <config>` with the full line for a binary that has it"
	case path == "modules.routes" && strings.Contains(msg, "reverse"):
		return "remove routes, or set mode: reverse"
	case strings.HasPrefix(path, "modules."):
		m := strings.TrimPrefix(path, "modules.")
		return "correct modules." + m + " as https://github.com/api-commons/line-spec/blob/main/MODULES.md#" + strings.ToLower(m) + " describes it"
	case path == "hub.token":
		return "set the environment variable or file hub.token names to the line token the hub issued (HUB.md)"
	case strings.HasPrefix(path, "hub"):
		return "correct hub as https://github.com/api-commons/line-spec/blob/main/HUB.md describes it"
	case strings.HasPrefix(path, "boundary"):
		return "check the boundary URL can be fetched, is signed with the pinned key if one is set, and that this line declares every module the boundary requires (BOUNDARIES.md)"
	case path != "":
		return "remove " + path + ": a line accepts " + settings
	}
	return "fix the YAML or JSON syntax"
}

var (
	modulePrefix = regexp.MustCompile(`(?s)^(modules\.\w+): (.*)$`)
	unknownKey   = regexp.MustCompile(`field (\S+) not found`)
)

// issuesOf turns any error from loading, building or joining a boundary into Issues.
func issuesOf(err error) Issues {
	var is Issues
	if !errors.As(err, &is) {
		msg := err.Error()
		switch m := modulePrefix.FindStringSubmatch(msg); {
		case m != nil:
			msg = m[2]
			if k := unknownKey.FindStringSubmatch(msg); k != nil {
				msg = k[1] + " is not a " + strings.TrimPrefix(m[1], "modules.") + " setting"
			}
			is = Issues{{Path: m[1], Message: msg}}
		case strings.HasPrefix(msg, "boundary"):
			is = Issues{{Path: "boundary", Message: msg}}
		default:
			is = Issues{{Message: msg}}
		}
	}
	for i := range is {
		if is[i].Fix == "" {
			is[i].Fix = fixFor(is[i].Path, is[i].Message)
		}
	}
	return is
}

// Check does everything a line does before it listens, and reports every
// reason it would refuse to start. nil means it would start.
func Check(path string) Issues {
	c, err := Load(path)
	if err != nil {
		return issuesOf(err)
	}
	if _, _, err := Start(c); err != nil {
		return issuesOf(err)
	}
	return nil
}

var does = map[string]string{
	"telemetry": "Sends a trace, a log record and a duration metric for every request to the OpenTelemetry collector, continuing the caller's trace.",
	"cors":      "Answers browsers' cross-origin preflights and allows only the origins listed.",
	"auth":      "Lets through only requests with a valid API key or JWT, and records who the consumer is.",
	"rateLimit": "Counts requests in fixed windows, tells callers their limit in RateLimit headers, and refuses with 429 once it is reached.",
	"routes":    "Decides where each request goes: by path prefix, or only to the operations an OpenAPI defines (404 or 405 otherwise).",
	"meter":     "Records the economics of the traffic: calls, bytes, AI tokens and cost, by operation and consumer.",
	"timeouts":  "Bounds how long the line waits to connect to the upstream and for its answer (504 when it is too slow).",
}

// Explanation is what a line does, in plain language.
type Explanation struct {
	Mode     string `json:"mode"`
	Upstream string `json:"upstream,omitempty"`
	Boundary any    `json:"boundary"`
	Modules  []struct {
		Module string `json:"module"`
		Does   string `json:"does"`
	} `json:"modules"`
}

// Explain describes a configuration module by module, in the order they apply.
func Explain(c *Config) Explanation {
	e := Explanation{Mode: c.Mode, Upstream: c.Upstream}
	if c.Boundary != nil {
		e.Boundary = c.Boundary.URL
	}
	for _, name := range Order {
		if _, ok := c.Modules[name]; ok {
			e.Modules = append(e.Modules, struct {
				Module string `json:"module"`
				Does   string `json:"does"`
			}{name, does[name]})
		}
	}
	return e
}

func (e Explanation) Text() string {
	var b strings.Builder
	if e.Mode == "forward" {
		b.WriteString("A forward line: it carries your application's calls out to the APIs it names.\n")
	} else {
		fmt.Fprintf(&b, "A reverse line in front of %s.\n", e.Upstream)
	}
	if e.Boundary != nil {
		fmt.Fprintf(&b, "It enforces the boundary at %s underneath its own settings.\n", e.Boundary)
	}
	if len(e.Modules) == 0 {
		b.WriteString("No modules: it forwards requests as they are and does nothing else.\n")
	}
	for i, m := range e.Modules {
		fmt.Fprintf(&b, "%d. %s: %s\n", i+1, m.Module, m.Does)
	}
	return b.String()
}

/* ------------------------------------------------------------------ init */

// InitOptions are the inputs of `line init`.
type InitOptions struct {
	From, Out, Mode, Upstream, Direction string
	Force                                bool
}

// InitResult is what `line init` wrote, and what to do next.
type InitResult struct {
	Written string   `json:"written"`
	Modules []string `json:"modules"`
	Next    []string `json:"next"`
}

var plain = regexp.MustCompile(`^[A-Za-z0-9:/._~%?=&+-]+$`)

func q(s string) string {
	if plain.MatchString(s) {
		return s
	}
	b, _ := json.Marshal(s)
	return string(b)
}

func slug(s string) string {
	s = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(s), "-")
	return strings.Trim(s, "-")
}

// source reads --from as a URL or a file, and returns its contents and absolute URL.
func source(from string) ([]byte, string, error) {
	if u, err := url.Parse(from); err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "file") {
		raw, err := ReadSource(from)
		return raw, from, err
	}
	abs, err := filepath.Abs(from)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(abs)
	return raw, (&url.URL{Scheme: "file", Path: abs}).String(), err
}

type openAPI struct {
	OpenAPI string `yaml:"openapi"`
	Info    struct {
		Title string `yaml:"title"`
	} `yaml:"info"`
	Servers []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Components struct {
		SecuritySchemes map[string]struct {
			Type   string `yaml:"type"`
			In     string `yaml:"in"`
			Name   string `yaml:"name"`
			Scheme string `yaml:"scheme"`
		} `yaml:"securitySchemes"`
	} `yaml:"components"`
	Apis []struct {
		Name       string `yaml:"name"`
		BaseURL    string `yaml:"baseURL"`
		Properties []struct {
			Type string `yaml:"type"`
			URL  string `yaml:"url"`
		} `yaml:"properties"`
	} `yaml:"apis"`
}

func absHTTP(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// Init writes a commented configuration that starts as it is.
func Init(o InitOptions) (*InitResult, error) {
	if o.Out == "" {
		o.Out = "line.yaml"
	}
	if o.Mode == "" {
		o.Mode = "reverse"
	}
	if o.Direction != "" && o.Direction != "produced" && o.Direction != "consumed" {
		return nil, fmt.Errorf("--direction: %q must be produced or consumed", o.Direction)
	}
	if _, err := os.Stat(o.Out); err == nil && !o.Force {
		return nil, fmt.Errorf("%s already exists; pass --force to replace it", o.Out)
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	res := &InitResult{}
	from := o.From
	if from == "" {
		from = "nothing"
	}
	w("# A line: Line 0.1, a composable edge (https://github.com/api-commons/line-spec).")
	w("# Written by `line init` from %s. Every setting says what it does; read it back", from)
	w("# with `line explain`, test it with `line check`, and run it with `line <this file>`.")
	w(`line: "0.1"`)

	if o.Mode == "forward" {
		w("# A name for this line, reported in its telemetry and usage.")
		w("name: outbound")
		w("# forward: your application sends its API calls through this line (set it as the HTTP")
		w("# proxy, e.g. HTTPS_PROXY=http://127.0.0.1:3128), and the line carries them out.")
		w("# HTTPS calls pass as tunnels the line cannot read: it counts calls and bytes per host,")
		w("# not tokens. For the full economics of one provider (an AI model API, say), run")
		w("# `line init --from https://api.provider.com` and point your SDK's base URL at that line.")
		w("mode: forward")
		w("# Where the line listens.")
		w(`listen: ":3128"`)
		w("modules:")
		writeMeter(w, true, "")
		res.Modules = []string{"meter"}
		res.Next = []string{"line check " + o.Out, "line " + o.Out, "HTTPS_PROXY=http://127.0.0.1:3128 <your application>", "curl http://127.0.0.1:3128/_line/usage"}
		return res, finish(o, b.String(), res)
	}

	var doc openAPI
	var raw []byte
	var src string
	if o.From != "" {
		var err error
		raw, src, err = source(o.From)
		if err == nil {
			_ = yaml.Unmarshal(raw, &doc)
		} else if !absHTTP(o.From) {
			return nil, fmt.Errorf("--from: %w", err)
		}
	}
	name, upstream, spec := "", o.Upstream, ""
	switch {
	case doc.OpenAPI != "":
		spec, name = src, doc.Info.Title
		if upstream == "" && len(doc.Servers) > 0 {
			upstream = doc.Servers[0].URL
		}
	case len(doc.Apis) > 0:
		a := doc.Apis[0]
		name = a.Name
		if upstream == "" {
			upstream = a.BaseURL
		}
		for _, p := range a.Properties {
			if strings.EqualFold(p.Type, "openapi") && p.URL != "" {
				base, _ := url.Parse(src)
				ref, err := url.Parse(p.URL)
				if err == nil {
					spec = base.ResolveReference(ref).String()
				}
				if raw, err := ReadSource(spec); err == nil {
					var od openAPI
					if yaml.Unmarshal(raw, &od) == nil {
						doc.Components = od.Components
					}
				}
				break
			}
		}
	default:
		if upstream == "" && absHTTP(o.From) {
			upstream = o.From
		}
	}
	if upstream != "" && !absHTTP(upstream) {
		if base, err := url.Parse(src); err == nil && absHTTP(src) {
			if ref, err := url.Parse(upstream); err == nil {
				upstream = base.ResolveReference(ref).String()
			}
		}
	}
	if !absHTTP(upstream) {
		return nil, errors.New("no upstream: --from names no absolute http(s) server; pass --upstream <url>")
	}
	if name = slug(name); name == "" {
		name = "edge"
	}
	w("# A name for this line, reported in its telemetry and usage.")
	w("name: %s", q(name))
	w("# reverse: this line stands in front of an API and forwards requests to it.")
	w("mode: reverse")
	w("# Where the line listens.")
	w(`listen: ":8080"`)
	w("# The API behind the line.")
	w("upstream: %s", q(upstream))
	w("modules:")
	if spec != "" {
		w("  # Only the operations this OpenAPI defines pass; any other path is a 404, any other")
		w("  # method a 405. The meter names each call by its operationId.")
		w("  routes:")
		w("    openapi: %s", q(spec))
		res.Modules = append(res.Modules, "routes")
	}
	writeMeter(w, false, o.Direction)
	res.Modules = append(res.Modules, "meter")
	names := make([]string, 0, len(doc.Components.SecuritySchemes))
	for n := range doc.Components.SecuritySchemes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := doc.Components.SecuritySchemes[n]
		switch {
		case s.Type == "apiKey" && (s.In == "header" || s.In == "query"):
			w("  # The API asks for an API key (%s %s). To require one at the line, uncomment this and", s.In, s.Name)
			w(`  # point keys at a JSON file: {"keys": [{"consumer": "acme", "key": "..."}]}.`)
			w("  # auth:")
			w("  #   apiKey: { in: %s, name: %s, keys: file:./keys.json }", s.In, s.Name)
		case s.Type == "oauth2" || s.Type == "openIdConnect" || (s.Type == "http" && strings.EqualFold(s.Scheme, "bearer")):
			w("  # The API asks for bearer tokens. To check JWTs at the line, uncomment this and")
			w("  # name your identity provider:")
			w("  # auth:")
			w("  #   jwt: { issuer: https://id.example.com, audience: %s }", q(name))
		}
	}
	res.Next = []string{"line check " + o.Out, "line explain " + o.Out, "line " + o.Out, "curl http://127.0.0.1:8080/_line/usage"}
	return res, finish(o, b.String(), res)
}

func writeMeter(w func(string, ...any), forward bool, direction string) {
	if direction == "consumed" {
		w("  # The economics of what your application consumes from this provider: calls, bytes,")
		w("  # AI tokens and cost, by operation and model. Point your SDK's base URL at this line.")
		w("  # Usage is served at /_line/usage, to this machine only.")
		w("  meter:")
		w("    direction: consumed")
		w("    expose: /_line/usage")
	} else if forward {
		w("  # The economics of what your application consumes: calls, bytes, AI tokens and cost,")
		w("  # by the provider called. Usage is served at /_line/usage, to this machine only.")
	} else {
		w("  # The economics of this API: calls, bytes, AI tokens and cost, by operation and")
		w("  # consumer. Usage is served at /_line/usage, to this machine only.")
	}
	if direction != "consumed" {
		w("  meter:")
		w("    expose: /_line/usage")
	}
	w("    # Add prices to see cost (the first matching rule applies; errors are never priced):")
	w("    # prices:")
	if forward {
		w("    #   - host: api.openai.com")
		w("    #     inputTokens: 2.50     # per million")
		w("    #     outputTokens: 10.00   # per million")
	} else {
		w("    #   - operation: createOrder")
		w("    #     call: 0.01")
		w("    #   - call: 0.001")
	}
	w("    # Or price AI calls from the provider's published plans, matched by model (APIs.io")
	w("    # publishes them for each provider, with the page and date every price was read from):")
	w("    # plans:")
	w("    #   url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml")
	w("    # Cap spend per window; once it is used up, requests get 429 until the window ends:")
	w("    # budget: { limit: 50, window: 24h }")
}

func finish(o InitOptions, text string, res *InitResult) error {
	if err := os.WriteFile(o.Out, []byte(text), 0o644); err != nil {
		return err
	}
	abs, err := filepath.Abs(o.Out)
	if err != nil {
		abs = o.Out
	}
	res.Written = abs
	return nil
}
