// Command line runs one line from a configuration file.
//
//	line <config.yaml>
//	line --config <config.yaml>
//
// This command includes every module. A smaller binary is the same file with
// fewer module imports: a line has exactly the modules it is built with.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	line "github.com/api-commons/line-go"
	_ "github.com/api-commons/line-go/modules/auth"
	_ "github.com/api-commons/line-go/modules/cors"
	_ "github.com/api-commons/line-go/modules/ratelimit"
	_ "github.com/api-commons/line-go/modules/routes"
	_ "github.com/api-commons/line-go/modules/telemetry"
	_ "github.com/api-commons/line-go/modules/timeouts"
)

func main() {
	path := flag.String("config", "", "path to the line configuration (YAML or JSON)")
	version := flag.Bool("version", false, "print the specification version and exit")
	flag.Parse()
	if *version {
		fmt.Println("line-go, Line specification", line.SpecVersion)
		return
	}
	if *path == "" && flag.NArg() == 1 {
		*path = flag.Arg(0)
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "usage: line <config.yaml>")
		os.Exit(2)
	}
	refuse := func(err error) { fmt.Fprintln(os.Stderr, "line: refusing to start:", err); os.Exit(1) }
	c, err := line.Load(*path)
	if err != nil {
		refuse(err)
	}
	handler, opts, err := line.Build(c)
	if err != nil {
		refuse(err)
	}
	log.Printf("line: %s mode on %s", c.Mode, c.Listen)
	server := &http.Server{Addr: c.Listen, Handler: handler, IdleTimeout: opts.IdleTimeout}
	log.Fatal(server.ListenAndServe())
}
