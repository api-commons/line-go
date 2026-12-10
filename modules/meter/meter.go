// Package meter records the economics of the traffic crossing a line: calls,
// bytes, AI tokens and cost, by operation and consumer. Importing it registers
// the module.
package meter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type price struct {
	Operation    string   `yaml:"operation"`
	Host         string   `yaml:"host"`
	Method       string   `yaml:"method"`
	Plan         string   `yaml:"plan"`
	Call         *float64 `yaml:"call"`
	Megabyte     *float64 `yaml:"megabyte"`
	InputTokens  *float64 `yaml:"inputTokens"`
	OutputTokens *float64 `yaml:"outputTokens"`
}

type config struct {
	Currency  string         `yaml:"currency"`
	Direction string         `yaml:"direction"`
	Expose    string         `yaml:"expose"`
	Prices    []price        `yaml:"prices"`
	Plans     *planRef       `yaml:"plans"`
	Budget    map[string]any `yaml:"budget"`
}

type planRef struct {
	URL  string `yaml:"url"`
	Plan string `yaml:"plan"`
}

// A plan's per-unit prices, read from an API Commons Plans document.
type plan struct {
	slug                   string
	input, output, perCall float64
}

func slugOf(s string) string {
	return strings.Trim(nonWord.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

func loadPlans(ref *planRef) ([]plan, string, error) {
	raw, err := line.ReadSource(ref.URL)
	if err != nil {
		return nil, "", err
	}
	var doc struct {
		Modified any `yaml:"modified"`
		Plans    []struct {
			ID      string `yaml:"id"`
			Name    string `yaml:"name"`
			Entries []struct {
				Name   string `yaml:"name"`
				Type   string `yaml:"type"`
				Metric string `yaml:"metric"`
				Unit   any    `yaml:"unit"`
				Price  any    `yaml:"price"`
			} `yaml:"entries"`
		} `yaml:"plans"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, "", err
	}
	if len(doc.Plans) == 0 {
		return nil, "", fmt.Errorf("no plans")
	}
	num := func(v any, dflt float64) float64 {
		var x float64
		if _, err := fmt.Sscan(fmt.Sprint(v), &x); err != nil || v == nil {
			return dflt
		}
		return x
	}
	var out []plan
	for _, p := range doc.Plans {
		if ref.Plan != "" && p.ID != ref.Plan && p.Name != ref.Plan {
			continue
		}
		pl := plan{slug: slugOf(p.Name)}
		for _, e := range p.Entries {
			if e.Type != "" && e.Type != "metered" {
				continue
			}
			per := num(e.Price, 0) / num(e.Unit, 1)
			switch m := strings.ToLower(e.Metric); {
			case m == "tokens" && e.Name == "input":
				pl.input = per
			case m == "tokens" && e.Name == "output":
				pl.output = per
			case m == "requests" || m == "calls":
				pl.perCall = per
			}
		}
		out = append(out, pl)
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("no plan %q", ref.Plan)
	}
	mod := ""
	if doc.Modified != nil {
		mod = fmt.Sprint(doc.Modified)
	}
	return out, mod, nil
}

// planFor finds the plan to price a call: the fixed plan, or the longest
// plan name that begins the model's.
func planFor(plans []plan, fixed bool, model string) *plan {
	if fixed {
		return &plans[0]
	}
	m := slugOf(model)
	var best *plan
	for i, p := range plans {
		if p.slug != "" && (m == p.slug || strings.HasPrefix(m, p.slug+"-")) && (best == nil || len(p.slug) > len(best.slug)) {
			best = &plans[i]
		}
	}
	return best
}

// Counts are the totals for one operation and consumer, or for the line.
type Counts struct {
	Operation string `json:"operation,omitempty"`
	Consumer  string `json:"consumer,omitempty"`
	Model     string `json:"model,omitempty"`
	Plan      string `json:"plan,omitempty"`
	Calls     int64  `json:"calls"`
	Errors    int64  `json:"errors"`
	// ErrorsBy is Errors by response status code, so a refusal (401, 403, 429)
	// can be told from a failure (5xx) and from a missing page (404).
	ErrorsBy     map[int]int64 `json:"errorsByStatus,omitempty"`
	BytesIn      int64         `json:"bytesIn"`
	BytesOut     int64         `json:"bytesOut"`
	InputTokens  int64         `json:"inputTokens"`
	OutputTokens int64         `json:"outputTokens"`
	Cost         float64       `json:"cost"`
}

func (c *Counts) add(o *Counts) {
	c.Calls += o.Calls
	c.Errors += o.Errors
	for st, n := range o.ErrorsBy {
		if c.ErrorsBy == nil {
			c.ErrorsBy = map[int]int64{}
		}
		c.ErrorsBy[st] += n
	}
	c.BytesIn += o.BytesIn
	c.BytesOut += o.BytesOut
	c.InputTokens += o.InputTokens
	c.OutputTokens += o.OutputTokens
	c.Cost += o.Cost
}

var currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)

func f(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

func round(x float64) float64 { return math.Round(x*1e6) / 1e6 }

func init() {
	line.Register("meter", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		c := config{Currency: "USD"}
		if node.Kind != 0 {
			if err := line.DecodeStrict(node, &c); err != nil {
				return nil, err
			}
		}
		if !currencyPattern.MatchString(c.Currency) {
			return nil, fmt.Errorf("currency: %q is not a three-letter currency code", c.Currency)
		}
		for i, p := range c.Prices {
			for _, v := range []*float64{p.Call, p.Megabyte, p.InputTokens, p.OutputTokens} {
				if v != nil && *v < 0 {
					return nil, fmt.Errorf("prices[%d]: prices cannot be negative", i)
				}
			}
		}
		if c.Expose != "" && !strings.HasPrefix(c.Expose, "/") {
			return nil, fmt.Errorf("expose: must be a path starting with /")
		}
		var plans []plan
		var pricing map[string]string
		if c.Plans != nil {
			var mod string
			var err error
			if plans, mod, err = loadPlans(c.Plans); err != nil {
				return nil, fmt.Errorf("plans: %s: %w", c.Plans.URL, err)
			}
			pricing = map[string]string{"source": c.Plans.URL, "modified": mod}
		}
		var budgets []line.Budget
		if c.Budget != nil {
			var node yaml.Node
			if err := node.Encode(c.Budget); err != nil {
				return nil, err
			}
			b, err := line.ParseBudget("default", node)
			if err != nil {
				return nil, err
			}
			budgets = append(budgets, b)
		}
		if s.Boundary != nil {
			budgets = append(budgets, s.Boundary.Budgets...)
		}
		type spend struct {
			start  time.Time
			window time.Duration
			cost   float64
		}
		var swept time.Time
		spent := map[string]*spend{} // budget name + key -> spend in its current window
		direction := "produced"
		if s.Config.Mode == "forward" {
			direction = "consumed"
		}
		switch c.Direction {
		case "":
		case "produced", "consumed":
			direction = c.Direction
		default:
			return nil, fmt.Errorf("direction: %q must be produced or consumed", c.Direction)
		}
		name := s.Config.Name
		if name == "" {
			name = "line"
		}
		since := time.Now().UTC().Format(time.RFC3339)
		var mu sync.Mutex
		usage := map[[4]string]*Counts{}

		if c.Expose != "" {
			s.Endpoints[c.Expose] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				total := Counts{}
				ops := make([]Counts, 0, len(usage))
				for _, u := range usage {
					total.add(u)
					o := *u
					o.Cost = round(o.Cost)
					ops = append(ops, o)
				}
				mu.Unlock()
				total.Cost = round(total.Cost)
				sort.Slice(ops, func(i, j int) bool {
					if ops[i].Cost != ops[j].Cost {
						return ops[i].Cost > ops[j].Cost
					}
					if ops[i].Calls != ops[j].Calls {
						return ops[i].Calls > ops[j].Calls
					}
					return ops[i].Operation+ops[i].Consumer < ops[j].Operation+ops[j].Consumer
				})
				w.Header().Set("Content-Type", "application/json")
				doc := map[string]any{
					"line": name, "direction": direction, "currency": c.Currency, "since": since,
					"totals": total, "operations": ops,
				}
				if pricing != nil {
					doc["pricing"] = pricing
				}
				json.NewEncoder(w).Encode(doc)
			})
		}

		start := time.Now()
		s.Metrics = append(s.Metrics, func() []map[string]any {
			type kv = map[string]any
			str := func(k, v string) kv { return kv{"key": k, "value": kv{"stringValue": v}} }
			now := fmt.Sprint(time.Now().UnixNano())
			t0 := fmt.Sprint(start.UnixNano())
			series := map[string][]kv{}
			point := func(name string, u *Counts, extra []kv, v any) {
				attrs := []kv{str("line.meter.operation", u.Operation), str("line.meter.consumer", u.Consumer),
					str("line.meter.direction", direction), str("line.meter.currency", c.Currency)}
				if u.Model != "" {
					attrs = append(attrs, str("line.meter.model", u.Model))
				}
				if u.Plan != "" {
					attrs = append(attrs, str("line.meter.plan", u.Plan))
				}
				p := kv{"attributes": append(attrs, extra...), "startTimeUnixNano": t0, "timeUnixNano": now}
				if f, ok := v.(float64); ok {
					p["asDouble"] = round(f)
				} else {
					p["asInt"] = fmt.Sprint(v)
				}
				series[name] = append(series[name], p)
			}
			mu.Lock()
			for _, u := range usage {
				point("line.meter.calls", u, nil, u.Calls)
				if len(u.ErrorsBy) == 0 {
					point("line.meter.errors", u, nil, u.Errors)
				}
				for st, n := range u.ErrorsBy {
					point("line.meter.errors", u, []kv{str("http.response.status_code", strconv.Itoa(st))}, n)
				}
				point("line.meter.bytes", u, []kv{str("line.meter.flow", "in")}, u.BytesIn)
				point("line.meter.bytes", u, []kv{str("line.meter.flow", "out")}, u.BytesOut)
				point("line.meter.tokens", u, []kv{str("line.meter.flow", "input")}, u.InputTokens)
				point("line.meter.tokens", u, []kv{str("line.meter.flow", "output")}, u.OutputTokens)
				point("line.meter.cost", u, nil, u.Cost)
			}
			mu.Unlock()
			units := map[string]string{"line.meter.calls": "{call}", "line.meter.errors": "{call}", "line.meter.bytes": "By", "line.meter.tokens": "{token}", "line.meter.cost": c.Currency}
			var out []map[string]any
			for _, name := range []string{"line.meter.calls", "line.meter.errors", "line.meter.bytes", "line.meter.tokens", "line.meter.cost"} {
				if pts := series[name]; len(pts) > 0 {
					out = append(out, kv{"name": name, "unit": units[name], "sum": kv{"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": pts}})
				}
			}
			return out
		})

		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				who := line.Consumer(r)
				budgets := budgets
				if p := line.PlanLimitsOf(r); p != nil && p.Budget != nil {
					budgets = append(budgets[:len(budgets):len(budgets)], *p.Budget)
				}
				budgetKey := func(b line.Budget) string {
					if b.Key == "consumer" {
						if who == "" {
							return b.Name + "|ip:" + line.ClientIP(r)
						}
						return b.Name + "|" + who
					}
					return b.Name
				}
				sharedID := func(b line.Budget) string {
					switch {
					case b.Key == "consumer" && who != "":
						return "budget/" + b.Name + "/consumer:" + who
					case b.Key == "consumer":
						return "budget/" + b.Name + "/ip:" + line.ClientIP(r)
					}
					return "budget/" + b.Name + "/global"
				}
				if len(budgets) > 0 {
					now := time.Now()
					mu.Lock()
					retry := 0
					for _, b := range budgets {
						if b.Shared != nil {
							start := line.Window(now, b.Window)
							if b.Shared.Known(sharedID(b), b.Window, start) >= b.Limit-1e-9 {
								retry = max(retry, int(math.Ceil(time.Unix(start, 0).Add(b.Window).Sub(now).Seconds())))
							}
							continue
						}
						sp := spent[budgetKey(b)]
						if sp != nil && now.Sub(sp.start) < b.Window && sp.cost >= b.Limit-1e-9 {
							retry = max(retry, int(math.Ceil(sp.start.Add(b.Window).Sub(now).Seconds())))
						}
					}
					mu.Unlock()
					if retry > 0 {
						w.Header().Set("Retry-After", fmt.Sprint(retry))
						line.Problem(w, http.StatusTooManyRequests, "Budget Exhausted", "the spend budget for this window is used up")
						return
					}
				}
				mcpOp := ""
				if line.Operation(r) == "" {
					mcpOp, r = mcpTool(r)
				}
				in := &countingReader{r: r.Body}
				if r.Body != nil && r.Body != http.NoBody {
					r.Body = in
				}
				rec := &recorder{ResponseWriter: w, status: http.StatusOK}
				next.ServeHTTP(rec, r)

				op := line.Operation(r)
				host := r.URL.Hostname()
				if host == "" {
					host, _, _ = net.SplitHostPort(r.Host)
					if host == "" {
						host = r.Host
					}
				}
				if op == "" && mcpOp != "" {
					op = mcpOp
				}
				if op == "" {
					if direction == "consumed" {
						op = r.Method + " " + host
					} else {
						seg := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]
						op = r.Method + " /" + seg
					}
				}
				consumer, plan := who, line.Plan(r)
				if consumer == "" {
					consumer = "anonymous"
				}
				n := &Counts{Calls: 1, BytesIn: in.n, BytesOut: rec.n}
				var model string
				n.InputTokens, n.OutputTokens, model = rec.tokens()
				if rec.status >= 400 {
					n.Errors = 1
					n.ErrorsBy = map[int]int64{rec.status: 1}
				} else {
					priced := false
					for _, p := range c.Prices {
						if (p.Operation == "" || p.Operation == op) && (p.Host == "" || strings.EqualFold(p.Host, host)) && (p.Method == "" || strings.EqualFold(p.Method, r.Method)) && (p.Plan == "" || p.Plan == plan) {
							n.Cost = f(p.Call) + f(p.Megabyte)*float64(n.BytesIn+n.BytesOut)/1e6 +
								f(p.InputTokens)*float64(n.InputTokens)/1e6 + f(p.OutputTokens)*float64(n.OutputTokens)/1e6
							priced = true
							break
						}
					}
					if !priced && plans != nil {
						if p := planFor(plans, c.Plans.Plan != "", model); p != nil {
							n.Cost = p.perCall + p.input*float64(n.InputTokens) + p.output*float64(n.OutputTokens)
						}
					}
				}
				key := [4]string{op, consumer, model, plan}
				now := time.Now()
				mu.Lock()
				u := usage[key]
				if u == nil {
					u = &Counts{Operation: op, Consumer: consumer, Model: model, Plan: plan}
					usage[key] = u
				}
				u.add(n)
				if now.Sub(swept) >= time.Minute { // spend in windows that are over
					for k, sp := range spent {
						if now.Sub(sp.start) >= sp.window {
							delete(spent, k)
						}
					}
					swept = now
				}
				for _, b := range budgets {
					if b.Shared != nil {
						if n.Cost > 0 {
							b.Shared.Add(sharedID(b), b.Window, line.Window(now, b.Window), n.Cost)
						}
						continue
					}
					k := budgetKey(b)
					sp := spent[k]
					if sp == nil || now.Sub(sp.start) >= b.Window {
						sp = &spend{start: now, window: b.Window}
						spent[k] = sp
					}
					sp.cost += n.Cost
				}
				mu.Unlock()
			})
		}, nil
	})
}

type countingReader struct {
	r io.ReadCloser
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
func (c *countingReader) Close() error { return c.r.Close() }

const maxJSON = 4 << 20 // JSON bodies above this are counted, not parsed

// recorder passes the response through untouched, counting it and keeping
// what it needs to find token usage: a JSON body, or the last event carrying usage.
type recorder struct {
	http.ResponseWriter
	status    int
	n         int64
	kind      string // "json", "stream" or ""
	body      bytes.Buffer
	line      []byte
	lastUsage []byte
	model     string // from any stream event naming one
	started   bool
}

var modelField = regexp.MustCompile(`"model"\s*:\s*"([^"]+)"`)

func (r *recorder) WriteHeader(code int) {
	if !r.started {
		r.started = true
		r.status = code
		ct := r.Header().Get("Content-Type")
		switch {
		case strings.HasPrefix(ct, "application/json"):
			r.kind = "json"
		case strings.HasPrefix(ct, "text/event-stream"):
			r.kind = "stream"
		}
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	if !r.started {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(p)
	r.n += int64(n)
	switch r.kind {
	case "json":
		if r.body.Len()+n <= maxJSON {
			r.body.Write(p[:n])
		} else {
			r.kind = ""
		}
	case "stream":
		r.line = append(r.line, p[:n]...)
		for {
			i := bytes.IndexByte(r.line, '\n')
			if i < 0 {
				break
			}
			l := bytes.TrimSpace(r.line[:i])
			r.line = r.line[i+1:]
			if r.model == "" && bytes.HasPrefix(l, []byte("data:")) {
				if m := modelField.FindSubmatch(l); m != nil {
					r.model = string(m[1])
				}
			}
			if bytes.HasPrefix(l, []byte("data:")) && bytes.Contains(l, []byte(`"usage"`)) {
				r.lastUsage = append([]byte(nil), bytes.TrimSpace(l[5:])...)
			}
		}
	}
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("hijack not supported")
}

// tokens reads usage as OpenAI (prompt_tokens, completion_tokens) or
// Anthropic (input_tokens, output_tokens) report it.
func (r *recorder) tokens() (int64, int64, string) {
	var raw []byte
	switch r.kind {
	case "json":
		raw = r.body.Bytes()
	case "stream":
		raw = r.lastUsage
	}
	if len(raw) == 0 {
		return 0, 0, r.model
	}
	var doc struct {
		Model string `json:"model"`
		Usage struct {
			Prompt     int64 `json:"prompt_tokens"`
			Completion int64 `json:"completion_tokens"`
			Input      int64 `json:"input_tokens"`
			Output     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0, 0, r.model
	}
	if doc.Model == "" {
		doc.Model = r.model
	}
	u := doc.Usage
	return u.Prompt + u.Input, u.Completion + u.Output, doc.Model
}

// mcpTool names an MCP tool call "tools/call <name>" (MODULES.md meter): a POST
// with a JSON body that is one JSON-RPC 2.0 message calling tools/call. It reads
// at most 1 MiB and puts it back, so the upstream receives the body unchanged.
func mcpTool(r *http.Request) (string, *http.Request) {
	if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody {
		return "", r
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.Contains(ct, "json") {
		return "", r
	}
	const max = 1 << 20
	head, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	if err != nil || len(head) > max {
		return "", r
	}
	var msg struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  struct {
			Name *string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(head, &msg) != nil || msg.JSONRPC != "2.0" || msg.Method != "tools/call" || msg.Params.Name == nil || *msg.Params.Name == "" {
		return "", r
	}
	return "tools/call " + *msg.Params.Name, r
}
