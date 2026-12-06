package cli

import (
	"testing"
)

func TestServiceCommandRegistered(t *testing.T) {
	opts := &rootOpts{dir: t.TempDir()}
	cmd := newServiceCmd(opts)
	if cmd.Use != "service" {
		t.Fatalf("Use = %q, want service", cmd.Use)
	}
	for _, name := range []string{"status", "enable", "disable"} {
		sub, _, err := cmd.Find([]string{name})
		if err != nil || sub == nil || sub.Name() != name {
			t.Fatalf("expected subcommand %q to be registered (err=%v)", name, err)
		}
	}
	if err := runServiceStatus(opts, true); err != nil {
		t.Fatalf("runServiceStatus(json=true): %v", err)
	}
	for _, argv := range [][]string{
		{"--json"},
		{"--json", "status"},
		{"status", "--json"},
	} {
		c := newServiceCmd(opts)
		c.SetArgs(argv)
		if err := c.Execute(); err != nil {
			t.Fatalf("Execute(%v): %v", argv, err)
		}
	}
}
