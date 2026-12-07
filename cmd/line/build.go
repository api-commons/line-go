package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"

	line "github.com/api-commons/line-go"
)

const modPath = "github.com/api-commons/line-go"

var pkgOf = map[string]string{"rateLimit": "ratelimit"}

type buildResult struct {
	Written string   `json:"written"`
	Bytes   int64    `json:"bytes"`
	Modules []string `json:"modules"`
	Without []string `json:"without"`
}

// build compiles a line binary holding only the modules config runs, so the
// code a line carries grows with what it declares. It needs a Go toolchain.
func build(config, outFile string) (*buildResult, error) {
	c, err := line.Load(config)
	if err != nil {
		return nil, err
	}
	need, err := line.Needs(c)
	if err != nil {
		return nil, err
	}
	var tags, without []string
	for _, m := range line.Order {
		if !contains(need, m) {
			p := pkgOf[m]
			if p == "" {
				p = m
			}
			tags = append(tags, "line_no_"+p)
			without = append(without, m)
		}
	}
	out, err := filepath.Abs(outFile)
	if err != nil {
		return nil, err
	}
	args := []string{"-trimpath", "-ldflags=-s -w", "-tags", strings.Join(tags, ",")}
	var cmd *exec.Cmd
	if v := version(); v != "" {
		tmp, err := os.MkdirTemp("", "line-build")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		cmd = exec.Command("go", append([]string{"install"}, append(args, modPath+"/cmd/line@"+v)...)...)
		cmd.Env = append(os.Environ(), "GOBIN="+tmp)
		if err := run(cmd); err != nil {
			return nil, err
		}
		if err := os.Rename(filepath.Join(tmp, "line"), out); err != nil {
			return nil, err
		}
	} else {
		dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", modPath).Output()
		if err != nil {
			return nil, fmt.Errorf("a development build of line builds from its source checkout; run it inside line-go")
		}
		cmd = exec.Command("go", append([]string{"build"}, append(args, "-o", out, "./cmd/line")...)...)
		cmd.Dir = strings.TrimSpace(string(dir))
		if err := run(cmd); err != nil {
			return nil, err
		}
	}
	st, err := os.Stat(out)
	if err != nil {
		return nil, err
	}
	return &buildResult{Written: out, Bytes: st.Size(), Modules: need, Without: without}, nil
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(bi.Main.Version) {
		return bi.Main.Version
	}
	return ""
}

func run(cmd *exec.Cmd) error {
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, b)
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
