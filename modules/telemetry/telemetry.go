// Package telemetry sends OpenTelemetry traces, logs and metrics over
// OTLP/HTTP JSON, and propagates W3C Trace Context. Importing it registers the module.
package telemetry

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type config struct {
	OTLP       string   `yaml:"otlp"`
	Signals    []string `yaml:"signals"`
	SampleRate *float64 `yaml:"sampleRate"`
}

// instanceID names this process for as long as it runs (service.instance.id).
var instanceID = randHex(16)

var traceparent = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

// Semantic-convention buckets for http.server.request.duration, in seconds.
var bounds = []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10}

type record struct {
	traceID, spanID, parentID string
	sampled                   bool
	method, path, host        string
	status                    int
	start, end                time.Time
}

func init() {
	line.Register("telemetry", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		c := config{Signals: []string{"logs", "metrics", "traces"}}
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(c.OTLP, "http://") && !strings.HasPrefix(c.OTLP, "https://") {
			return nil, fmt.Errorf("otlp: an http(s) URL is required")
		}
		for _, sig := range c.Signals {
			if sig != "logs" && sig != "metrics" && sig != "traces" {
				return nil, fmt.Errorf("signals: %q is not logs, metrics or traces", sig)
			}
		}
		rate := 1.0
		if c.SampleRate != nil {
			if *c.SampleRate < 0 || *c.SampleRate > 1 {
				return nil, fmt.Errorf("sampleRate: must be between 0 and 1")
			}
			rate = *c.SampleRate
		}
		name := s.Config.Name
		if name == "" {
			name = "line"
		}
		ex := &exporter{bases: []string{strings.TrimSuffix(c.OTLP, "/")}, service: name, signals: c.Signals, client: &http.Client{Timeout: 3 * time.Second}, setup: s}
		if b := s.Boundary; b != nil {
			for _, u := range b.ExtraOTLP {
				ex.bases = append(ex.bases, strings.TrimSuffix(u, "/"))
			}
			ex.boundaryID, ex.boundaryVersion = b.ID, b.Version
		}
		go ex.loop(s.Done)
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := &record{spanID: randHex(8), method: r.Method, path: r.URL.Path, host: r.Host, start: time.Now()}
				if m := traceparent.FindStringSubmatch(r.Header.Get("Traceparent")); m != nil && m[1] != strings.Repeat("0", 32) {
					rec.traceID, rec.parentID = m[1], m[2]
					rec.sampled = m[3] == "01"
				} else {
					rec.traceID = randHex(16)
					rec.sampled = mrand.Float64() < rate
				}
				flags := "00"
				if rec.sampled {
					flags = "01"
				}
				r.Header.Set("Traceparent", "00-"+rec.traceID+"-"+rec.spanID+"-"+flags)
				sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
				next.ServeHTTP(sw, r)
				rec.status, rec.end = sw.status, time.Now()
				ex.add(rec)
			})
		}, nil
	})
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status, w.wroteHeader = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("connection cannot be hijacked")
	}
	return hj.Hijack()
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

/* ------------------------------------------------------------- exporting */

type exporter struct {
	bases                       []string
	service                     string
	boundaryID, boundaryVersion string
	signals                     []string
	client                      *http.Client
	mu                          sync.Mutex
	pending                     []*record
	setup                       *line.Setup // for metrics other modules contribute
}

func (e *exporter) add(r *record) {
	e.mu.Lock()
	e.pending = append(e.pending, r)
	e.mu.Unlock()
}

func (e *exporter) loop(done <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		stopping := false
		select {
		case <-tick.C:
		case <-done:
			// Replaced by a refresh: requests still in flight on the old
			// modules finish within the grace period, then the rest is flushed.
			time.Sleep(2 * time.Second)
			stopping = true
		}
		e.flush()
		if stopping {
			return
		}
	}
}

func (e *exporter) flush() {
	{
		e.mu.Lock()
		batch := e.pending
		e.pending = nil
		e.mu.Unlock()
		if len(batch) == 0 {
			return
		}
		// Dropped on failure: telemetry never holds up the line.
		if slices.Contains(e.signals, "traces") {
			e.post("/v1/traces", e.traces(batch))
		}
		if slices.Contains(e.signals, "logs") {
			e.post("/v1/logs", e.logs(batch))
		}
		if slices.Contains(e.signals, "metrics") {
			e.post("/v1/metrics", e.metrics(batch))
		}
	}
}

func (e *exporter) post(path string, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		return
	}
	for _, base := range e.bases {
		resp, err := e.client.Post(base+path, "application/json", bytes.NewReader(raw))
		if err == nil {
			resp.Body.Close()
		}
	}
}

type kv = map[string]any

func str(k, v string) kv       { return kv{"key": k, "value": kv{"stringValue": v}} }
func num(k string, v int) kv   { return kv{"key": k, "value": kv{"intValue": strconv.Itoa(v)}} }
func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func (r *record) attributes() []kv {
	return []kv{str("http.request.method", r.method), str("url.path", r.path), num("http.response.status_code", r.status), str("server.address", r.host)}
}

func (e *exporter) resource() kv {
	attrs := []kv{str("service.name", e.service), str("service.instance.id", instanceID), str("line.mode", e.setup.Config.Mode)}
	if e.setup.Config.Upstream != "" {
		attrs = append(attrs, str("line.upstream", e.setup.Config.Upstream))
	}
	var mods []string
	for _, m := range line.Order {
		if _, ok := e.setup.Config.Modules[m]; ok {
			mods = append(mods, m)
		}
	}
	attrs = append(attrs, str("line.modules", strings.Join(mods, ",")))
	if e.boundaryID != "" {
		attrs = append(attrs, str("line.boundary.id", e.boundaryID), str("line.boundary.version", e.boundaryVersion))
	}
	return kv{"attributes": attrs}
}

var scope = kv{"name": "line-go", "version": line.SpecVersion}

func (e *exporter) traces(batch []*record) kv {
	var spans []kv
	for _, r := range batch {
		if !r.sampled {
			continue
		}
		span := kv{"traceId": r.traceID, "spanId": r.spanID, "name": r.method, "kind": 2,
			"startTimeUnixNano": nanos(r.start), "endTimeUnixNano": nanos(r.end), "attributes": r.attributes()}
		if r.parentID != "" {
			span["parentSpanId"] = r.parentID
		}
		if r.status >= 500 {
			span["status"] = kv{"code": 2}
		}
		spans = append(spans, span)
	}
	return kv{"resourceSpans": []kv{{"resource": e.resource(), "scopeSpans": []kv{{"scope": scope, "spans": spans}}}}}
}

func (e *exporter) logs(batch []*record) kv {
	var records []kv
	for _, r := range batch {
		records = append(records, kv{"timeUnixNano": nanos(r.end), "severityNumber": 9, "severityText": "INFO",
			"body":       kv{"stringValue": fmt.Sprintf("%s %s %d", r.method, r.path, r.status)},
			"attributes": r.attributes(), "traceId": r.traceID, "spanId": r.spanID})
	}
	return kv{"resourceLogs": []kv{{"resource": e.resource(), "scopeLogs": []kv{{"scope": scope, "logRecords": records}}}}}
}

func (e *exporter) metrics(batch []*record) kv {
	type agg struct {
		method string
		status int
		count  int
		sum    float64
		bucket []int
	}
	groups := map[string]*agg{}
	start, end := batch[0].start, batch[0].end
	for _, r := range batch {
		k := r.method + " " + strconv.Itoa(r.status)
		g := groups[k]
		if g == nil {
			g = &agg{method: r.method, status: r.status, bucket: make([]int, len(bounds)+1)}
			groups[k] = g
		}
		d := r.end.Sub(r.start).Seconds()
		g.count++
		g.sum += d
		i, _ := slices.BinarySearch(bounds, d)
		g.bucket[i]++
		if r.start.Before(start) {
			start = r.start
		}
		if r.end.After(end) {
			end = r.end
		}
	}
	var points []kv
	for _, g := range groups {
		counts := make([]string, len(g.bucket))
		for i, n := range g.bucket {
			counts[i] = strconv.Itoa(n)
		}
		points = append(points, kv{"startTimeUnixNano": nanos(start), "timeUnixNano": nanos(end), "count": strconv.Itoa(g.count),
			"sum": math.Round(g.sum*1e6) / 1e6, "bucketCounts": counts, "explicitBounds": bounds,
			"attributes": []kv{str("http.request.method", g.method), num("http.response.status_code", g.status)}})
	}
	metrics := []kv{{"name": "http.server.request.duration", "unit": "s", "histogram": kv{"aggregationTemporality": 1, "dataPoints": points}}}
	for _, more := range e.setup.Metrics {
		metrics = append(metrics, more()...)
	}
	return kv{"resourceMetrics": []kv{{"resource": e.resource(), "scopeMetrics": []kv{{"scope": scope, "metrics": metrics}}}}}
}
