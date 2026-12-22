package main

import (
	"os"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	cmd, help, err := parseCommand(nil)
	if err != nil || help || cmd.name != "serve" {
		t.Fatal("no arguments should start the server")
	}

	for _, arg := range []string{"help", "-h", "--help"} {
		cmd, help, err := parseCommand([]string{arg})
		if err != nil || !help || cmd.name != "" {
			t.Fatalf("%s should show general help", arg)
		}
	}

	var listing strings.Builder
	command{}.usage(&listing)
	for _, name := range []string{"serve", "migrate", "bootstrap-dev", "grant-dev", "revoke-dev", "invite-dev"} {
		cmd, help, err := parseCommand([]string{name})
		if err != nil || help || cmd.name != name || !strings.Contains(listing.String(), name) {
			t.Errorf("%s should be listed and runnable", name)
		}
		for _, args := range [][]string{{"help", name}, {name, "-h"}, {name, "--help"}} {
			got, help, err := parseCommand(args)
			if err != nil || !help || got != cmd {
				t.Errorf("%v should show command help", args)
			}
		}
		var detail strings.Builder
		cmd.usage(&detail)
		if !strings.Contains(detail.String(), "bndspace-auth "+name) || !strings.Contains(detail.String(), cmd.description) {
			t.Errorf("incomplete help for %s", name)
		}
	}
}

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{"unknown"}, {"--unknown"}, {"help", "unknown"}, {"unknown", "--help"},
		{"serve", "--unknown"}, {"migrate", "extra"}, {"grant-dev", "extra"},
		{"invite-dev", "--help", "extra"}, {"--help", "extra"},
	} {
		cmd, _, err := parseCommand(args)
		if err == nil || cmd.name != "" {
			t.Errorf("expected a usage error for %v", args)
		}
	}
}

func TestIncompleteOperatorInput(t *testing.T) {
	for _, tc := range []struct{ name, input, field string }{
		{"grant-dev", "  \n", "Operator ID"},
		{"revoke-dev", "operator\n", "Target account sub"},
		{"bootstrap-dev", "operator\nlogin\n\n", "Full name"},
		{"invite-dev", "operator\nstaff\nexample@example.org\n", "Full name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			_, err = writer.WriteString(tc.input)
			writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			// No service should be called before all required input is present.
			err = operate(t.Context(), nil, tc.name, in, &out)
			if _, ok := err.(inputError); !ok || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected an input error for %s, got %v", tc.field, err)
			}
			if !strings.HasSuffix(out.String(), tc.field+" > ") {
				t.Errorf("unexpected prompts: %q", out.String())
			}
		})
	}
}
