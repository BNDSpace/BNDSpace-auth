package accounts

import "testing"

func TestManagementPolicy(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		actor                       Account
		manageUsers, manageManagers bool
	}{
		{"ordinary user", Account{Status: "normal", Agreed: true, Identity: "staff", Role: "user"}, false, false},
		{"staff admin", Account{Status: "normal", Agreed: true, Identity: "staff", Role: "admin"}, true, false},
		{"unbound student", Account{Status: "normal", Agreed: true, Identity: "student", Role: "dev"}, false, false},
		{"alumni dev", Account{Status: "normal", Agreed: true, Identity: "student", StudentID: "01234567", Enrollment: "alumni", Role: "dev"}, true, true},
		{"pending agreements", Account{Status: "normal", Identity: "staff", Role: "dev"}, false, false},
		{"banned", Account{Status: "banned", Agreed: true, Identity: "staff", Role: "dev"}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.actor
			if a.Manager() != tt.manageUsers || a.Manages(Account{Role: "user"}) != tt.manageUsers ||
				a.Developer() != tt.manageManagers || a.Manages(Account{Role: "admin"}) != tt.manageManagers || a.Manages(Account{Role: "dev"}) != tt.manageManagers {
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
