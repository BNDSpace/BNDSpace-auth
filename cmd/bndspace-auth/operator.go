package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"golang.org/x/term"
)

// Only use prompt labels here. Submitted values must stay out of error messages.
type inputError string

func (e inputError) Error() string { return string(e) }

func operatorID(who string) string {
	operator := fmt.Sprintf("uid=%d", os.Getuid())
	if u, err := user.Current(); err == nil && u.Username != "" {
		operator += "/" + u.Username
	}
	return operator + "/" + who
}

func operate(ctx context.Context, directory *accounts.Directory, name string, in *os.File, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	read := func(label string) (string, error) {
		fmt.Fprint(out, label, " > ")
		if !scanner.Scan() {
			return "", inputError("could not read " + label)
		}
		value := strings.TrimSpace(scanner.Text())
		if value == "" {
			return "", inputError(label + " is required")
		}
		return value, nil
	}

	who, err := read("Operator ID")
	if err != nil {
		return err
	}
	operator := operatorID(who)
	switch name {
	case "bootstrap-dev":
		var reg auth.Registration
		if reg.Nickname, err = read("Username"); err != nil {
			return err
		}
		if reg.RealName, err = read("Full name"); err != nil {
			return err
		}
		if reg.Email, err = read("Email"); err != nil {
			return err
		}
		fmt.Fprint(out, "Password > ")
		pass, err := term.ReadPassword(int(in.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return inputError("could not read password from terminal")
		}
		reg.Password = string(pass)
		return auth.Bootstrap(ctx, directory, operator, reg)
	case "grant-dev", "revoke-dev":
		target, err := read("Target account sub")
		if err != nil {
			return err
		}
		return admin.OperatorPrivilege(ctx, directory, operator, target, name == "grant-dev")
	case "invite-dev":
		var invite admin.Invite
		if invite.Identity, err = read("Identity (student / staff)"); err != nil {
			return err
		}
		if invite.Email, err = read("Email"); err != nil {
			return err
		}
		if invite.Identity == "staff" {
			if invite.RealName, err = read("Full name"); err != nil {
				return err
			}
		}
		mail, err := app.LoadMail()
		if err != nil {
			return err
		}
		inviter := admin.NewInviter(directory, mail.Origin, mail.Send)
		locale := i18n.Environment(os.Getenv("LANG"))
		return inviter.InviteDev(i18n.With(ctx, locale), operator, invite)
	default:
		return inputError("unknown operator command")
	}
}
