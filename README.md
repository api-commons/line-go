# line-go

The Go implementation of **[Line](https://github.com/api-commons/line-spec)**, a composable edge: a proxy with one setting, `reverse` or `forward`, and nothing else until you declare a module.

```sh
go install github.com/api-commons/line-go/cmd/line@latest
line line.yaml
```

```yaml
line: "0.1"
mode: reverse
listen: ":8080"
upstream: https://api.example.com
```

Built on the standard library's `net/http` and `httputil.ReverseProxy`; the only dependency is `gopkg.in/yaml.v3`.

## Status

Passes the full Line 0.1 conformance suite: 10 core cases and 44 module cases (54 of 54). Modules: `timeouts`, `cors`, `auth` (API key, JWT with RS256/ES256 from the issuer's published keys), `rateLimit` (IETF RateLimit headers), `routes` (prefix rules, OpenAPI operation matching), `telemetry` (OpenTelemetry traces, logs and metrics over OTLP/HTTP JSON, W3C Trace Context). `routes.overlay` and `boundary` are not provided yet, so declaring them is a refusal to start, as the specification requires.

```sh
go build -o bin/line ./cmd/line
node ../line-spec/conformance/run.mjs --cmd "./bin/line {config}"
```

Each module is its own Go package under `modules/` that registers itself when imported. `cmd/line` imports all six; a build that leaves an import out does not contain that module, and refuses any configuration that declares it.

## License

Apache-2.0. The specification is in [line-spec](https://github.com/api-commons/line-spec).
