// Command line runs one line from a configuration file.
//
//	line <config.yaml>
//	line --config <config.yaml>
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	line "github.com/api-commons/line-go"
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
	c, err := line.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "line: refusing to start:", err)
		os.Exit(1)
	}
	log.Printf("line: %s mode on %s", c.Mode, c.Listen)
	log.Fatal(http.ListenAndServe(c.Listen, line.Handler(c)))
}
