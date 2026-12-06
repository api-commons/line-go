// Package timeouts bounds how long a line waits. Importing it registers the module.
package timeouts

import (
	line "github.com/api-commons/line-go"
	"gopkg.in/yaml.v3"
)

type config struct {
	Connect  string `yaml:"connect"`
	Upstream string `yaml:"upstream"`
	Idle     string `yaml:"idle"`
}

func init() {
	line.Register("timeouts", func(s *line.Setup, node yaml.Node) (line.Middleware, error) {
		var c config
		if err := line.DecodeStrict(node, &c); err != nil {
			return nil, err
		}
		var err error
		if s.Options.ConnectTimeout, err = line.Duration(c.Connect); err != nil {
			return nil, err
		}
		if s.Options.ResponseHeaderTimeout, err = line.Duration(c.Upstream); err != nil {
			return nil, err
		}
		if s.Options.IdleTimeout, err = line.Duration(c.Idle); err != nil {
			return nil, err
		}
		return nil, nil
	})
}
