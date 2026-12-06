package line

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var examples = map[string]string{
	"timeouts":  "timeouts:\n  connect: 2s     # to reach the upstream\n  upstream: 30s   # for its answer (504 after)\n",
	"cors":      "cors:\n  origins: [https://app.example.com]\n  credentials: false\n",
	"auth":      "auth:\n  apiKey:\n    in: header\n    name: x-api-key\n    keys: file:./keys.json   # {\"keys\": [{\"consumer\": \"acme\", \"key\": \"...\"}]}\n",
	"rateLimit": "rateLimit:\n  limit: 100\n  window: 60s\n  key: consumer   # ip, consumer or global\n",
	"routes":    "routes:\n  openapi: file:./openapi.yaml   # only its operations pass\n",
	"meter":     "meter:\n  expose: /_line/usage\n  prices:                # first match wins; errors are never priced\n    - operation: createOrder\n      call: 0.01\n  plans:                 # or price AI calls from published plans, by model\n    url: https://raw.githubusercontent.com/api-evangelist/openai/main/plans/openai-plans-pricing.yml\n  budget: { limit: 50, window: 24h }   # 429 once spent\n",
	"telemetry": "telemetry:\n  otlp: http://127.0.0.1:4318   # an OpenTelemetry collector\n",
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func props(required []string, p map[string]any) map[string]any {
	s := map[string]any{"type": "object", "properties": p}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var str = map[string]any{"type": "string"}

var mcpTools = []mcpTool{
	{"line_init", "Write a commented Line configuration that starts as it is, from an OpenAPI, an APIs.json or the URL of an API (or for outbound calls, mode forward). Never overwrites without force.",
		props([]string{"out"}, map[string]any{"from": str, "out": str, "mode": map[string]any{"enum": []string{"reverse", "forward"}}, "upstream": str, "direction": map[string]any{"enum": []string{"produced", "consumed"}, "description": "consumed: a reverse line in front of a provider your application calls"}, "force": map[string]any{"type": "boolean"}})},
	{"line_check", "Would this line start? If not, every reason, with the setting it concerns and a fix to apply.",
		props([]string{"config"}, map[string]any{"config": str})},
	{"line_explain", "What this line does, module by module, in plain language.",
		props([]string{"config"}, map[string]any{"config": str})},
	{"line_module", "What a module does, a YAML block that turns it on, and where it is specified. Omit module for all of them.",
		props(nil, map[string]any{"module": str})},
	{"line_usage", "The economics a running line's meter reports: calls, errors, bytes, AI tokens and cost, by operation and consumer.",
		props(nil, map[string]any{"url": str})},
}

type rpc struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// ServeMCP answers MCP requests (newline-delimited JSON-RPC) until in closes.
func ServeMCP(in io.Reader, out io.Writer) {
	enc := json.NewEncoder(out)
	reply := func(id json.RawMessage, result any, rpcErr map[string]any) {
		m := map[string]any{"jsonrpc": "2.0", "id": id}
		if rpcErr != nil {
			m["error"] = rpcErr
		} else {
			m["result"] = result
		}
		enc.Encode(m)
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var m rpc
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			reply(json.RawMessage("null"), nil, map[string]any{"code": -32700, "message": "parse error"})
			continue
		}
		if len(m.ID) == 0 {
			continue // a notification
		}
		switch m.Method {
		case "initialize":
			reply(m.ID, map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "line", "version": SpecVersion},
				"instructions":    "Line is a gateway made of only the modules you declare. Start with line_init, make line_check pass (line_module explains each module), run `line <config>`, then read the economics with line_usage.",
			}, nil)
		case "ping":
			reply(m.ID, map[string]any{}, nil)
		case "tools/list":
			reply(m.ID, map[string]any{"tools": mcpTools}, nil)
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			json.Unmarshal(m.Params, &p)
			result, err := callTool(p.Name, p.Arguments)
			if err != nil {
				reply(m.ID, map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}}, nil)
				continue
			}
			raw, _ := json.Marshal(result)
			reply(m.ID, map[string]any{"structuredContent": result, "content": []any{map[string]any{"type": "text", "text": string(raw)}}}, nil)
		default:
			reply(m.ID, nil, map[string]any{"code": -32601, "message": "method not found: " + m.Method})
		}
	}
}

func arg(a map[string]any, k string) string {
	s, _ := a[k].(string)
	return s
}

func callTool(name string, a map[string]any) (any, error) {
	switch name {
	case "line_init":
		force, _ := a["force"].(bool)
		return Init(InitOptions{From: arg(a, "from"), Out: arg(a, "out"), Mode: arg(a, "mode"), Upstream: arg(a, "upstream"), Direction: arg(a, "direction"), Force: force})
	case "line_check":
		if arg(a, "config") == "" {
			return nil, fmt.Errorf("config is required: the path of a line configuration")
		}
		if is := Check(arg(a, "config")); is != nil {
			return map[string]any{"valid": false, "errors": is}, nil
		}
		return map[string]any{"valid": true, "errors": []any{}}, nil
	case "line_explain":
		c, err := Load(arg(a, "config"))
		if err != nil {
			return nil, fmt.Errorf("%v (line_check says how to fix it)", err)
		}
		return Explain(c), nil
	case "line_module":
		want := arg(a, "module")
		var list []map[string]any
		for _, n := range Order {
			if _, ok := modules[n]; !ok || (want != "" && !strings.EqualFold(want, n)) {
				continue
			}
			list = append(list, map[string]any{"module": n, "does": does[n], "example": examples[n],
				"docs": "https://github.com/api-commons/line-spec/blob/main/MODULES.md#" + strings.ToLower(n)})
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("%q is not a module this build provides: %s", want, strings.Join(Order, ", "))
		}
		return map[string]any{"modules": list}, nil
	case "line_usage":
		u := arg(a, "url")
		if u == "" {
			u = "http://127.0.0.1:8080/_line/usage"
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(u)
		if err != nil {
			return nil, fmt.Errorf("no line answered at %s: start it with `line <config>`, and give its meter an expose path (%v)", u, err)
		}
		defer resp.Body.Close()
		var v any
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&v) != nil {
			return nil, fmt.Errorf("%s did not answer with usage (HTTP %d): is meter.expose set to this path?", u, resp.StatusCode)
		}
		return v, nil
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}
