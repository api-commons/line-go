package line

import "fmt"

// Provided is whether this binary was built with the named module.
func Provided(name string) bool { _, ok := modules[name]; return ok }

// ProvidedModules lists the modules this binary was built with, in Order.
func ProvidedModules() []string {
	var out []string
	for _, n := range Order {
		if Provided(n) {
			out = append(out, n)
		}
	}
	return out
}

// Needs lists the modules a line would run, in Order: the ones it declares,
// the ones they imply, and, with a boundary, the ones its floor applies now.
// A smaller binary is enough for this line; line build makes one.
func Needs(c *Config) ([]string, error) {
	mods := c.Modules
	var floor *Floor
	if c.Boundary != nil {
		chain, _, err := fetchChain(*c.Boundary)
		if err != nil {
			return nil, err
		}
		if mods, floor, err = effective(c, chain); err != nil {
			return nil, err
		}
	}
	var out []string
	for _, n := range Order {
		if _, ok := mods[n]; ok || implied(n, mods, floor) {
			out = append(out, n)
		}
	}
	for n := range mods {
		if !contains(Order, n) {
			return nil, fmt.Errorf("modules.%s: not a module", n)
		}
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func missing(name string) error {
	return fmt.Errorf("this line was built without the %s module; run `line build <config>` for a binary with the modules this line declares, or use the full line", name)
}
