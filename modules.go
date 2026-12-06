package line

import "net/http"

// Module wraps a line's handler with one capability. A module is registered
// by its package's init, so a build that does not import it does not have it.
type Module interface {
	Wrap(next http.Handler, config []byte) (http.Handler, error)
}

var modules = map[string]Module{}

// Register makes a module available under the name it has in line.schema.json.
func Register(name string, m Module) { modules[name] = m }
