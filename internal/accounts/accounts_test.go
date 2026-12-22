package accounts

import "testing"

func TestManagementPolicy(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		actor                       Account
		manageUsers, manageManagers bool
	}{
		{"ordinary user", Account{Status: "normal", Agreed: true, Identity: "staff", Privilege: "user"}, false, false},
		{"staff admin", Account{Status: "normal", Agreed: true, Identity: "staff", Privilege: "admin"}, true, false},
		{"unbound student", Account{Status: "normal", Agreed: true, Identity: "student", Privilege: "dev"}, false, false},
		{"alumni dev", Account{Status: "normal", Agreed: true, Identity: "student", StudentID: "01234567", RosterStatus: "alumni", Privilege: "dev"}, true, true},
		{"pending agreements", Account{Status: "normal", Identity: "staff", Privilege: "dev"}, false, false},
		{"banned", Account{Status: "banned", Agreed: true, Identity: "staff", Privilege: "dev"}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.actor
			if a.Manager() != tt.manageUsers || a.Manages(Account{Privilege: "user"}) != tt.manageUsers ||
				a.Developer() != tt.manageManagers || a.Manages(Account{Privilege: "admin"}) != tt.manageManagers || a.Manages(Account{Privilege: "dev"}) != tt.manageManagers {
				t.Fatal("unexpected privileges")
			}
		})
	}
}

func TestAgreementsRequireAllCurrentVersions(t *testing.T) {
	if !Accepted("yes", PrivacyVersion, TermsVersion) || Accepted("no", PrivacyVersion, TermsVersion) ||
		Accepted("yes", "old", TermsVersion) || Accepted("yes", PrivacyVersion, "old") {
		t.Fatal("unexpected agreement decision")
	}
}
