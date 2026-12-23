package oauth

import (
	"net/url"
	"slices"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
)

func TestClaimsAndConsent(t *testing.T) {
	a := accounts.Account{Privilege: "dev", Sub: "123", Identity: "student", StudentID: "01234567", RosterStatus: "alumni", RealName: "真名", Agreed: true, Status: "normal"}
	if !a.Manager() {
		t.Fatal("alumni dev should retain privileges")
	}
	info := claims(a, []string{"enrollment"})
	if len(info) != 2 || info["roster_status"] != "alumni" {
		t.Fatal(info)
	}
	a.Nickname = "student"
	info = claims(a, []string{"profile", "real_name", "enrollment", "privilege"})
	if len(info) != 5 || info["name"] != a.RealName || info["nickname"] != a.Nickname || info["preferred_username"] != a.Nickname || info["roster_status"] != a.RosterStatus {
		t.Fatal(info)
	}
	a.StudentID = ""
	if a.Manager() {
		t.Fatal("unbound dev allowed")
	}
	a.Identity = "staff"
	if len(claims(a, []string{"student_id", "education", "enrollment", "privilege"})) != 1 {
		t.Fatal("staff student claims")
	}
	private := []string{"openid", "real_name", "student_id"}
	offline := append(slices.Clone(private), "offline_access")
	if needsConsent(true, Grant{}, private, nil) || !needsConsent(true, Grant{}, offline, nil) {
		t.Fatal("trusted scopes")
	}
	g := Grant{Approved: offline, OfflineApproved: offline}
	if needsConsent(false, g, offline, nil) || !needsConsent(true, g, append(offline, "email"), nil) || !needsConsent(true, g, offline, []string{"consent"}) {
		t.Fatal("reconsent")
	}
}

func TestReturnOrigins(t *testing.T) {
	for _, tt := range []struct {
		requested string
		redirects []string
		want      []string
	}{
		{"https://app.example.org/cb?x=1", []string{"https://other.example.org/cb"}, []string{"https://app.example.org"}},
		{"http://127.0.0.1:49152/cb", []string{"http://127.0.0.1/cb"}, []string{"http://127.0.0.1:49152"}},
		{"", []string{"https://a.example.org/1", "https://a.example.org/2", "https://b.example.org:8443/"}, []string{"https://a.example.org", "https://b.example.org:8443"}},
		{"https://app.example.org;script-src/cb", nil, nil},
		{"javascript:alert(1)", nil, nil},
	} {
		c := hydra.Challenge{URL: "https://auth.example.org/oauth2/auth?" + url.Values{"redirect_uri": {tt.requested}}.Encode()}
		c.Client.Redirects = tt.redirects
		if got := returnOrigins(c); !slices.Equal(got, tt.want) {
			t.Errorf("%q %v: got %v", tt.requested, tt.redirects, got)
		}
	}
}
