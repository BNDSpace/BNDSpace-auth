package main

import (
	"errors"
	"fmt"
	"io"
)

type command struct {
	name, description string
}

var commands = []command{
	{"serve", "Start the HTTP server and background worker (default)."},
	{"migrate", "Apply pending database migrations."},
	{"bootstrap-dev", "Create the first staff developer in an empty directory."},
	{"grant-dev", "Grant the dev role to an existing account."},
	{"revoke-dev", "Change a developer's role to user."},
	{"invite-dev", "Email a developer invitation to a student or staff member."},
}

func (cmd command) usage(w io.Writer) {
	if cmd.name != "" {
		fmt.Fprintf(w, "Usage: bndspace-auth %s\n\n%s\n", cmd.name, cmd.description)
		return
	}
	fmt.Fprintln(w, "Usage: bndspace-auth [command] [-h | --help]")
	fmt.Fprintln(w, "       bndspace-auth help [command]")
	fmt.Fprintln(w, "\nCommands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-15s %s\n", c.name, c.description)
	}
}

func helpFlag(arg string) bool { return arg == "-h" || arg == "--help" }

func parseCommand(args []string) (cmd command, help bool, err error) {
	if len(args) == 0 {
		args = []string{"serve"}
	}
	name := args[0]
	switch {
	case len(args) == 1:
		if name == "help" || helpFlag(name) {
			return command{}, true, nil
		}
	case len(args) == 2 && name == "help":
		name, help = args[1], true
	case len(args) == 2 && helpFlag(args[1]):
		help = true
	default:
		return command{}, false, errors.New("unexpected arguments")
	}
	for _, c := range commands {
		if c.name == name {
			return c, help, nil
		}
	}
	return command{}, false, errors.New("unknown command")
}
