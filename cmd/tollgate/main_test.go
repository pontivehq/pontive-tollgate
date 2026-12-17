package main

import (
	"bytes"
	"strings"
	"testing"
)

func env(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

func TestFlags(t *testing.T) {
	c, err := parseFlags(nil, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "tollgate.yaml" || c.listen != ":9001" || c.maxBodyBytes != 1<<20 || c.managementURL != "" {
		t.Errorf("defaults: %+v", c)
	}

	c, err = parseFlags(nil, env(map[string]string{
		envMap: "/etc/tollgate/map.yaml", envListen: ":7000", envMaxBodyBytes: "2048",
		"PONTIVE_MANAGEMENT_URL": "https://api.eu.pontive.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "/etc/tollgate/map.yaml" || c.listen != ":7000" || c.maxBodyBytes != 2048 || c.managementURL != "https://api.eu.pontive.com" {
		t.Errorf("from the environment: %+v", c)
	}

	c, err = parseFlags([]string{"-map", "a.yaml", "-listen", ":1", "-check"}, env(map[string]string{envMap: "b.yaml"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.mapPath != "a.yaml" || c.listen != ":1" || !c.check {
		t.Errorf("a flag wins: %+v", c)
	}

	for _, bad := range []struct {
		args []string
		env  map[string]string
	}{
		{nil, map[string]string{envMaxBodyBytes: "lots"}},
		{[]string{"-max-body-bytes", "0"}, nil},
		{[]string{"extra"}, nil},
		{[]string{"-secret-key", "x"}, nil},
	} {
		if _, err := parseFlags(bad.args, env(bad.env)); err == nil {
			t.Errorf("%v %v parsed", bad.args, bad.env)
		}
	}
}

func TestCheck(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-check", "-map", "../../internal/mapfile/testdata/tollgate.yaml"}, &out, env(nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the map is good") {
		t.Errorf("output %q", out.String())
	}
	if err := run([]string{"-check", "-map", "testdata/missing.yaml"}, &out, env(nil)); err == nil {
		t.Error("a missing map checked")
	}
	// Serving needs the key for the example's api_id.
	err := run([]string{"-map", "../../internal/mapfile/testdata/tollgate.yaml"}, &out, env(nil))
	if err == nil || !strings.Contains(err.Error(), "PONTIVE_SECRET_KEY") {
		t.Errorf("serving without a key: %v", err)
	}
}
