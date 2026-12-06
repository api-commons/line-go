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
	Call         *float64 `yaml:"call"`
	Megabyte     *float64 `yaml:"megabyte"`
	InputTokens  *float64 `yaml:"inputTokens"`
	OutputTokens *float64 `yaml:"outputTokens"`
}

type config struct {
	Currency string  `yaml:"currency"`
	Expose   string  `yaml:"expose"`
	Prices   []price `yaml:"prices"`
}

// Counts are the totals for one operation and consumer, or for the line.
type Counts struct {
	Operation    string  `json:"operation,omitempty"`
	Consumer     string  `json:"consumer,omitempty"`
	Calls        int64   `json:"calls"`
	Errors       int64   `json:"errors"`
	BytesIn      int64   `json:"bytesIn"`
	BytesOut     int64   `json:"bytesOut"`
	InputTokens  int64   `json:"inputTokens"`
	OutputTokens int64   `json:"outputTokens"`
	Cost         float64 `json:"cost"`
}

func (c *Counts) add(o *Counts) {
	c.Calls += o.Calls
	c.Errors += o.Errors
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
		direction := "produced"
		if s.Config.Mode == "forward" {
			direction = "consumed"
		}
		name := s.Config.Name
		if name == "" {
			name = "line"
		}
		since := time.Now().UTC().Format(time.RFC3339)
		var mu sync.Mutex
		usage := map[[2]string]*Counts{}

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
				json.NewEncoder(w).Encode(map[string]any{
					"line": name, "direction": direction, "currency": c.Currency, "since": since,
					"totals": total, "operations": ops,
				})
			})
		}

		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				if op == "" {
					if direction == "consumed" {
						op = r.Method + " " + host
					} else {
						seg := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]
						op = r.Method + " /" + seg
					}
				}
				consumer := line.Consumer(r)
				if consumer == "" {
					consumer = "anonymous"
				}
				n := &Counts{Calls: 1, BytesIn: in.n, BytesOut: rec.n}
				n.InputTokens, n.OutputTokens = rec.tokens()
				if rec.status >= 400 {
					n.Errors = 1
				} else {
					for _, p := range c.Prices {
						if (p.Operation == "" || p.Operation == op) && (p.Host == "" || strings.EqualFold(p.Host, host)) && (p.Method == "" || strings.EqualFold(p.Method, r.Method)) {
							n.Cost = f(p.Call) + f(p.Megabyte)*float64(n.BytesIn+n.BytesOut)/1e6 +
								f(p.InputTokens)*float64(n.InputTokens)/1e6 + f(p.OutputTokens)*float64(n.OutputTokens)/1e6
							break
						}
					}
				}
				key := [2]string{op, consumer}
				mu.Lock()
				u := usage[key]
				if u == nil {
					u = &Counts{Operation: op, Consumer: consumer}
					usage[key] = u
				}
				u.add(n)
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
	started   bool
}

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
func (r *recorder) tokens() (int64, int64) {
	var raw []byte
	switch r.kind {
	case "json":
		raw = r.body.Bytes()
	case "stream":
		raw = r.lastUsage
	}
	if len(raw) == 0 {
		return 0, 0
	}
	var doc struct {
		Usage struct {
			Prompt     int64 `json:"prompt_tokens"`
			Completion int64 `json:"completion_tokens"`
			Input      int64 `json:"input_tokens"`
			Output     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0, 0
	}
	u := doc.Usage
	return u.Prompt + u.Input, u.Completion + u.Output
}
