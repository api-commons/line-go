// Command line runs, writes, checks and explains lines.
//
//	line <config>                 run a line (also: line run <config>)
//	line init --from <source>     write a commented configuration
//	line check <config> [--json]  would it start? if not, why, and how to fix it
//	line explain <config> [--json]
//	line mcp                      the same, as an MCP server over stdio
//
//	line build <config> [--out <file>]  a binary with only the modules this line runs
//
// This command includes every module unless built with line_no_<module> tags;
// a line has exactly the modules it is built with (mod_*.go).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	line "github.com/api-commons/line-go"
)

func out(asJSON bool, v any, text string) {
	if asJSON {
		json.NewEncoder(os.Stdout).Encode(v)
	} else {
		fmt.Print(text)
	}
}

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 {
		switch args[0] {
		case "mcp":
			line.ServeMCP(os.Stdin, os.Stdout)
			return
		case "run", "init", "check", "explain", "build":
			cmd, args = args[0], args[1:]
		case "--version", "-version":
			fmt.Println("line-go, Line specification", line.SpecVersion)
			return
		}
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	asJSON := fs.Bool("json", false, "answer in JSON")
	config := fs.String("config", "", "path to the line configuration")
	from := fs.String("from", "", "init: an OpenAPI, an APIs.json, or the URL of an API")
	outFile := fs.String("out", "", "init: the file to write (line.yaml); build: the binary to write (line)")
	mode := fs.String("mode", "reverse", "init: reverse or forward")
	upstream := fs.String("upstream", "", "init: the API's URL, when the source does not name one")
	force := fs.Bool("force", false, "init: replace an existing file")
	direction := fs.String("direction", "", "init: consumed for a reverse line in front of a provider your application calls")
	// Flags may follow the config path: line check line.yaml --json
	var pos []string
	for len(args) > 0 {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *config == "" && len(pos) > 0 {
		*config = pos[0]
	}
	usage := func() {
		fmt.Fprintln(os.Stderr, "usage: line [run|check|explain] <config> | line init --from <source>")
		os.Exit(2)
	}

	switch cmd {
	case "init":
		if *outFile == "" {
			*outFile = "line.yaml"
		}
		res, err := line.Init(line.InitOptions{From: *from, Out: *outFile, Mode: *mode, Upstream: *upstream, Direction: *direction, Force: *force})
		if err != nil {
			out(*asJSON, map[string]any{"error": err.Error()}, "line init: "+err.Error()+"\n")
			os.Exit(1)
		}
		out(*asJSON, res, fmt.Sprintf("wrote %s\nnext:\n  %s\n", res.Written, joinLines(res.Next)))
	case "check":
		if *config == "" {
			usage()
		}
		issues := line.Check(*config)
		if issues == nil {
			out(*asJSON, map[string]any{"valid": true, "errors": []any{}}, *config+": this line would start\n")
			return
		}
		text := *config + ": this line would refuse to start\n"
		for _, i := range issues {
			text += fmt.Sprintf("  %s: %s\n    fix: %s\n", i.Path, i.Message, i.Fix)
		}
		out(*asJSON, map[string]any{"valid": false, "errors": issues}, text)
		os.Exit(1)
	case "build":
		if *config == "" {
			usage()
		}
		if *outFile == "" {
			*outFile = "line"
		}
		res, err := build(*config, *outFile)
		if err != nil {
			out(*asJSON, map[string]any{"error": err.Error()}, "line build: "+err.Error()+"\n")
			os.Exit(1)
		}
		out(*asJSON, res, fmt.Sprintf("wrote %s (%d bytes) with %v\n", res.Written, res.Bytes, res.Modules))
	case "explain":
		if *config == "" {
			usage()
		}
		c, err := line.Load(*config)
		if err != nil {
			fmt.Fprintln(os.Stderr, "line explain:", err, "(run line check for how to fix it)")
			os.Exit(1)
		}
		e := line.Explain(c)
		out(*asJSON, e, e.Text())
	default:
		if *config == "" {
			usage()
		}
		refuse := func(err error) { fmt.Fprintln(os.Stderr, "line: refusing to start:", err); os.Exit(1) }
		c, err := line.Load(*config)
		if err != nil {
			refuse(err)
		}
		handler, opts, err := line.Start(c)
		if err != nil {
			refuse(err)
		}
		log.Printf("line: %s mode on %s", c.Mode, c.Listen)
		server := &http.Server{Addr: c.Listen, Handler: handler, IdleTimeout: opts.IdleTimeout}
		log.Fatal(server.ListenAndServe())
	}
}

func joinLines(l []string) string {
	s := ""
	for i, x := range l {
		if i > 0 {
			s += "\n  "
		}
		s += x
	}
	return s
}
