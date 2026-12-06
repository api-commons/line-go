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

Passes the Line 0.1 **core** conformance suite (10 of 10). No modules yet: a configuration that declares one, or a `boundary`, is refused at startup, as the specification requires. A line never ignores a setting.

```sh
go build -o bin/line ./cmd/line
node ../line-spec/conformance/run.mjs --cmd "./bin/line {config}"
```

Modules will ship as separate Go packages that register themselves when imported, so a binary contains only the modules it was built with.

## License

Apache-2.0. The specification is in [line-spec](https://github.com/api-commons/line-spec).
