package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func FuzzConfigLoad(f *testing.F) {
	dir := f.TempDir()
	f.Add([]byte("server:\n  bind: 127.0.0.1:8080\n  dev_insecure_cookies: true\n"))
	f.Add([]byte("backup:\n  deposit_interval: 15m\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := Defaults()
		if err := yaml.Unmarshal(data, &c); err != nil {
			return
		}
		c.DataDir = dir
		_ = validate(c, false)
	})
}
