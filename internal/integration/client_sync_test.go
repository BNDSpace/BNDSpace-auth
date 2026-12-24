package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"
)

func newClient() oauth.ClientConfig {
	return oauth.ClientConfig{ID: "sync_" + accounts.Random()[:12], Name: "Example", Public: true, Enabled: true, Redirects: []string{"https://app.example.org/callback"}}
}

func TestClientSyncDoesNotBlockWrites(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"client":{"client_id":"` + c.ID + `"},"requested_scope":["openid"]}`))
			return
		}
		if r.Method != http.MethodPost {
			t.Error("unexpected Hydra decision while synchronization is pending")
			w.WriteHeader(500)
			return
		}
		close(started)
		<-release
		w.WriteHeader(201)
	}))
	defer server.Close()
	s.config.Hydra.Admin = server.URL
	done := make(chan error, 1)
	go func() {
		_, err := s.OAuth.SaveClient(ctx, key, c, false)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("save failed before publication: %v", err)
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("client synchronization never started")
	}
	func() {
		defer close(release)
		fast, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		_, pending, err := s.OAuth.Clients(fast, dev, c.ID)
		check(t, err)
		if !pending.Pending || pending.NeedsSecret {
			t.Fatal("public client must be pending")
		}
		if _, _, err = s.OAuth.SSO(fast, key, "login", false); !errors.Is(err, problem.Denied) {
			t.Fatalf("pending client login: %v", err)
		}
		if _, err = s.OAuth.SaveClient(fast, key, c, false); !errors.Is(err, problem.Key("errors.clientBusy")) {
			t.Fatalf("same-client edit: %v", err)
		}
		check(t, s.Roster.Edit(fast, key, roster.Entry{StudentID: "00123456", RealName: "Sample", Label: "初一", RosterStatus: "current"}, 0))
	}()
	check(t, <-done)
	_, saved, err := s.OAuth.Clients(ctx, dev, c.ID)
	check(t, err)
	if saved.Pending {
		t.Fatal("synchronized client still pending")
	}
}

func TestClientRetryAndReconciliation(t *testing.T) {
	s, raw, dev := fixture(t)
	waitForHydra(t, s)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	var calls atomic.Int32
	offline := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer offline.Close()
	hydra := s.config.Hydra
	adminURL := hydra.Admin
	pending := func(c oauth.ClientConfig) store.ClientsRow {
		t.Helper()
		_, state, err := s.OAuth.Clients(ctx, dev, c.ID)
		check(t, err)
		return state
	}
	due := func(c oauth.ClientConfig) {
		t.Helper()
		_, err := s.DB.Exec(ctx, "UPDATE clients SET retry_at=now() WHERE id=$1", c.ID)
		check(t, err)
	}
	hydra.Admin = offline.URL
	if _, err := s.OAuth.SaveClient(ctx, key, c, false); !errors.Is(err, problem.Key("errors.clientPending")) || !pending(c).Pending {
		t.Fatalf("expected pending public client: %v", err)
	}
	hydra.Admin = adminURL
	due(c)
	s.OAuth.RetryClientSync(ctx)
	t.Cleanup(func() { hydra.Admin = adminURL; hydra.DeleteClient(context.Background(), c.ID) })
	if pending(c).Pending {
		t.Fatal("retry did not publish client")
	}

	// Model a lost acknowledgement after Hydra created the client. A repeated
	// POST must reconcile the same registration without creating another row.
	_, err := s.DB.Exec(ctx, "UPDATE clients SET sync_state='create', retry_at=now() WHERE id=$1", c.ID)
	check(t, err)
	s.OAuth.RetryClientSync(ctx)
	if pending(c).Pending {
		t.Fatal("already-created client was not reconciled")
	}

	private := newClient()
	private.Public = false
	hydra.Admin = offline.URL
	if secret, err := s.OAuth.SaveClient(ctx, key, private, false); err == nil || secret != "" || !pending(private).NeedsSecret {
		t.Fatal("expected an interactive retry after confidential create failed")
	}
	due(private)
	before := calls.Load()
	s.OAuth.RetryClientSync(ctx)
	if calls.Load() != before {
		t.Fatal("worker attempted to issue a secret")
	}
	hydra.Admin = adminURL
	secret, err := s.OAuth.SaveClient(ctx, key, private, false)
	check(t, err)
	t.Cleanup(func() { hydra.Admin = adminURL; hydra.DeleteClient(context.Background(), private.ID) })
	if secret == "" || pending(private).Pending {
		t.Fatal("interactive retry failed")
	}

	hydra.Admin = offline.URL
	if value, err := s.OAuth.SaveClient(ctx, key, private, true); err == nil || value != "" || !pending(private).NeedsSecret {
		t.Fatal("failed rotation did not preserve pending state")
	}
	// A configuration-only save must carry the pending rotation forward.
	private.Name = "New display name"
	if secret, err := s.OAuth.SaveClient(ctx, key, private, false); !errors.Is(err, problem.Key("errors.clientPending")) || secret != "" {
		t.Fatal("configuration edit lost the pending rotation")
	}
	state := pending(private)
	if state.Name != private.Name || !state.Pending || !state.NeedsSecret {
		t.Fatal("editing configuration overwrote sync state")
	}
	hydra.Admin = adminURL
	rotated, err := s.OAuth.SaveClient(ctx, key, private, false)
	check(t, err)
	if rotated == "" || rotated == secret || pending(private).Pending {
		t.Fatal("failed rotation did not complete on resave")
	}
}

func TestRotationAuditFollowsPublication(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	c.Public = false
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	s.config.Hydra.Admin = server.URL
	_, err := s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	if _, err = s.OAuth.SaveClient(ctx, key, c, true); !errors.Is(err, problem.Key("errors.clientPending")) {
		t.Fatalf("expected an unconfirmed rotation, got %v", err)
	}
	assertAudit := func(want ...string) {
		t.Helper()
		events, err := s.Admin.Audit(ctx, dev, c.ID, 100)
		check(t, err)
		var got []string
		for _, ev := range events.Items {
			if ev.Action != "client.rotate" && ev.Action != "client.rotate.request" {
				continue
			}
			if ev.Actor != dev.Sub || len(ev.Fields) != 1 {
				t.Fatal("rotation event must record the developer and revision")
			}
			got = append(got, ev.Action+" "+ev.Result+" "+ev.Fields[0])
		}
		if !slices.Equal(got, want) {
			t.Fatalf("rotation events = %v, want %v", got, want)
		}
	}
	assertAudit("client.rotate unconfirmed revision:2", "client.rotate.request pending revision:2")
	secret, err := s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	if secret == "" {
		t.Fatal("missing confirmed rotation result")
	}
	assertAudit("client.rotate success revision:3", "client.rotate.request pending revision:3",
		"client.rotate unconfirmed revision:2", "client.rotate.request pending revision:2")
}

func TestMissingConfidentialClientRequiresInteractiveRecovery(t *testing.T) {
	s, raw, dev := fixture(t)
	waitForHydra(t, s)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	c.Public = false
	_, err := s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	h := s.config.Hydra
	t.Cleanup(func() { h.DeleteClient(context.Background(), c.ID) })
	// Simulate an independent restore of the Hydra database.
	check(t, h.DeleteClient(ctx, c.ID))
	c.Name = "Renamed"
	if secret, err := s.OAuth.SaveClient(ctx, key, c, false); !errors.Is(err, problem.Key("errors.clientMissing")) || secret != "" {
		t.Fatal("a normal edit must not silently generate a new secret")
	}
	_, state, err := s.OAuth.Clients(ctx, dev, c.ID)
	check(t, err)
	if !state.Pending || !state.NeedsSecret {
		t.Fatal("missing remote registration must require developer action")
	}
	_, err = s.DB.Exec(ctx, "UPDATE clients SET retry_at=now() WHERE id=$1", c.ID)
	check(t, err)
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("worker retried a missing confidential client")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	adminURL := h.Admin
	h.Admin = worker.URL
	s.OAuth.RetryClientSync(ctx)
	h.Admin = adminURL
	worker.Close()
	secret, err := s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	_, state, err = s.OAuth.Clients(ctx, dev, c.ID)
	check(t, err)
	if secret == "" || state.Pending || state.NeedsSecret {
		t.Fatal("interactive recovery failed")
	}
}

func TestClientBackoffStartsAtFailure(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	failure := make(chan time.Time, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Use the database clock so the assertion needs no timing tolerance or sleep.
		var at time.Time
		if err := s.DB.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
			t.Error(err)
		}
		failure <- at
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	s.config.Hydra.Admin = server.URL
	if _, err := s.OAuth.SaveClient(ctx, key, c, false); !errors.Is(err, problem.Key("errors.clientPending")) {
		t.Fatalf("expected a pending save, got %v", err)
	}
	var retry time.Time
	check(t, s.DB.QueryRow(ctx, "SELECT retry_at FROM clients WHERE id=$1", c.ID).Scan(&retry))
	select {
	case at := <-failure:
		if delay := retry.Sub(at); delay < time.Second {
			t.Fatalf("first retry scheduled only %v after failure", delay)
		}
	default:
		t.Fatal("no publication attempt")
	}
}

func TestRefreshExcludesOnlySameClientEdits(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	c := newClient()
	c.Scopes = []string{"openid", "offline_access"}
	q := store.New(s.DB)
	ref, err := q.NewGrantRef(ctx)
	check(t, err)
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/clients":
			w.WriteHeader(http.StatusCreated)
		case "/admin/clients/" + c.ID:
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/admin/oauth2/introspect":
			use := "access_token"
			if r.FormValue("token") == "first" {
				use = "refresh_token"
			}
			fmt.Fprintf(w, `{"active":true,"sub":%q,"client_id":%q,"scope":"openid offline_access","token_use":%q,"ext":{"grant_ref":%q}}`, dev.Sub, c.ID, use, ref)
		case "/oauth2/token":
			close(started)
			<-release
			fmt.Fprint(w, `{"access_token":"new","refresh_token":"second"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	s.config.Hydra.Admin, s.config.Hydra.Public = server.URL, server.URL
	_, err = s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	check(t, q.SaveGrant(ctx, store.SaveGrantParams{
		Sub: dev.Sub, ClientID: c.ID, Ref: ref, Scopes: c.Scopes, Approved: c.Scopes, OfflineApproved: c.Scopes,
	}))

	done := make(chan error, 1)
	go func() {
		status, body, err := s.OAuth.Exchange(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"first"}}, "")
		if err == nil && (status != 200 || !bytes.Contains(body, []byte("second"))) {
			err = fmt.Errorf("refresh lost its replacement, status %d", status)
		}
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("refresh stopped before rotation: %v", err)
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("refresh did not reach Hydra")
	}
	fast, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	c.Name = "Renamed"
	_, editErr := s.OAuth.SaveClient(fast, key, c, false)
	_, otherErr := s.OAuth.SaveClient(fast, key, newClient(), false)
	close(release)
	if err := <-done; err != nil {
		t.Error(err)
	}
	check(t, otherErr)
	if !errors.Is(editErr, problem.Key("errors.clientBusy")) {
		t.Fatalf("expected same-client edit to be busy, got %v", editErr)
	}
	if _, err = s.OAuth.SaveClient(ctx, key, c, false); !errors.Is(err, problem.Key("errors.clientPending")) {
		t.Fatalf("save after refresh did not reach Hydra: %v", err)
	}
}
