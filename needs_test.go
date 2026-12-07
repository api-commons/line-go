package line

import (
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNeedsDeclaredAndImplied(t *testing.T) {
	var c Config
	if err := yaml.Unmarshal([]byte(`
line: "0.1"
mode: reverse
upstream: http://127.0.0.1:9
modules:
  meter: {}
  auth: {apiKey: {header: x-api-key, keys: [{consumer: a, key: k}]}}
`), &c); err != nil {
		t.Fatal(err)
	}
	got, err := Needs(&c)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"auth", "rateLimit", "meter"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Needs = %v, want %v", got, want)
	}
	c.Modules = nil
	if got, _ := Needs(&c); len(got) != 0 {
		t.Fatalf("an empty declaration needs %v", got)
	}
}
