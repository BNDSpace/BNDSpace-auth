package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Hydra struct{ Admin, Public string }

var transport = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type upstreamError int

func (e upstreamError) Error() string { return fmt.Sprintf("Hydra HTTP %d", e) }

func (h Hydra) call(ctx context.Context, method, path string, input, out any) error {
	var body io.Reader
	media := "application/json"
	if form, ok := input.(url.Values); ok {
		body = strings.NewReader(form.Encode())
		media = "application/x-www-form-urlencoded"
	} else if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.Admin+"/admin/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", media)
	resp, err := transport.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return upstreamError(resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

type Token struct {
	Active     bool
	Sub, Scope string
	Client     string `json:"client_id"`
	Use        string `json:"token_use"`
	Ext        struct {
		Ref string `json:"grant_ref"`
	}
}

func (h Hydra) inspect(ctx context.Context, token string) (Token, error) {
	var r Token
	err := h.call(ctx, "POST", "oauth2/introspect", url.Values{"token": {token}}, &r)
	if err != nil {
		return r, err
	}
	if !r.Active || r.Sub == "" || r.Client == "" || r.Ext.Ref == "" {
		return r, denied
	}
	return r, nil
}

func (t *change) revokeAll(id, keep string, keepSessions, forget bool) error {
	if !keepSessions {
		if err := t.exec("DELETE FROM sessions WHERE account_id=$1 AND digest<>$2", id, keep); err != nil {
			return err
		}
	}
	if err := t.exec(`INSERT INTO revocations(account_id,kind,target) VALUES($1,'login','') ON CONFLICT DO NOTHING`, id); err != nil {
		return err
	}
	if err := t.exec(`DELETE FROM login_sessions WHERE session_digest IN (SELECT digest FROM sessions WHERE account_id=$1)`, id); err != nil {
		return err
	}
	if err := t.exec(`INSERT INTO revocations(account_id,kind,target) SELECT account_id,'consent',client_id
  FROM app_grants WHERE account_id=$1 ON CONFLICT DO NOTHING`, id); err != nil {
		return err
	}
	if forget {
		return t.exec("DELETE FROM app_grants WHERE account_id=$1", id)
	}
	// Preserve local consent but make tokens and outstanding codes permanently obsolete.
	return t.exec("UPDATE app_grants SET ref=gen_random_uuid() WHERE account_id=$1", id)
}

func (s *Service) Logout(ctx context.Context, key string, all bool) error {
	if key == "" {
		return denied
	}
	err := s.write(ctx, key, func(t *change) error {
		if all {
			if err := t.revokeAll(t.actor, "", false, false); err != nil {
				return err
			}
			return t.audit(t.actor, "logout.all", "")
		}
		if err := t.exec(`INSERT INTO revocations(account_id,kind,target) SELECT $1,'session',sid FROM login_sessions
    WHERE session_digest=$2 ON CONFLICT DO NOTHING`, t.actor, key); err != nil {
			return err
		}
		return t.exec("DELETE FROM sessions WHERE digest=$1", key)
	})
	if err == nil {
		s.Drain(ctx)
	}
	return err
}

func (s *Service) Revoke(ctx context.Context, key, id string) error {
	err := s.write(ctx, key, func(t *change) error {
		if t.user.Sub == "" {
			return denied
		}
		if err := t.exec(`WITH gone AS (DELETE FROM app_grants WHERE account_id=$1 AND client_id=$2 RETURNING *)
   INSERT INTO revocations(account_id,kind,target) SELECT account_id,'consent',client_id FROM gone ON CONFLICT DO NOTHING`, t.actor, id); err != nil {
			return err
		}
		return t.audit(t.actor, "grant.revoke", "", id)
	})
	if err == nil {
		s.Drain(ctx)
	}
	return err
}

// Claim jobs with row locks. A pending job blocks new consents for its exact target
// until the upstream deletion has completed and the local transaction commits.
func (s *Service) drainOne(ctx context.Context) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var id int64
	var sub, kind, target string
	if err = tx.QueryRow(ctx, `SELECT id,account_id::text,kind,target FROM revocations
  WHERE retry_at<=now() ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id, &sub, &kind, &target); err != nil {
		return err
	}
	path := "oauth2/auth/sessions/login?subject=" + url.QueryEscape(sub)
	switch kind {
	case "session":
		path = "oauth2/auth/sessions/login?sid=" + url.QueryEscape(target)
	case "consent":
		path = "oauth2/auth/sessions/consent?subject=" + url.QueryEscape(sub) + "&client=" + url.QueryEscape(target)
	}
	err = s.Hydra.call(ctx, "DELETE", path, nil, nil)
	if err == nil || errors.Is(err, upstreamError(404)) {
		_, err = tx.Exec(ctx, "DELETE FROM revocations WHERE id=$1", id)
	} else {
		_, err = tx.Exec(ctx, `UPDATE revocations SET attempts=attempts+1,retry_at=now()+least(300,power(2,least(attempts,9))) * interval '1 second' WHERE id=$1`, id)
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) Drain(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	for i := 0; i < 32; i++ {
		if s.drainOne(ctx) != nil {
			return
		}
	}
}

func (s *Service) Worker(ctx context.Context) {
	retry := time.NewTicker(3 * time.Second)
	defer retry.Stop()
	clean := time.NewTicker(10 * time.Minute)
	defer clean.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			s.Drain(ctx)
		case <-clean.C:
			for _, q := range []string{
				"DELETE FROM password_resets WHERE expires_at<now()",
				"DELETE FROM sessions WHERE expires_at<now()",
				"UPDATE invitations SET username=NULL,email=NULL WHERE expires_at<now() AND email IS NOT NULL",
			} {
				s.DB.Exec(ctx, q)
			}
		}
	}
}

type Challenge struct {
	Client struct {
		ID string `json:"client_id"`
	}
	Subject      string
	Skip         bool
	Scope        []string `json:"requested_scope"`
	URL          string   `json:"request_url"`
	LoginSession string   `json:"login_session_id"`
	Session      string   `json:"session_id"`
}

func (h Hydra) challenge(ctx context.Context, kind, code string) (c Challenge, err error) {
	if code == "" {
		return c, invalid
	}
	err = h.call(ctx, "GET", "oauth2/auth/requests/"+kind+"?"+kind+"_challenge="+url.QueryEscape(code), nil, &c)
	return
}

func (h Hydra) decide(ctx context.Context, kind, code string, accept bool, body map[string]any) (string, error) {
	verb := "accept"
	if !accept {
		verb = "reject"
	}
	var out struct {
		URL string `json:"redirect_to"`
	}
	err := h.call(ctx, "PUT", "oauth2/auth/requests/"+kind+"/"+verb+"?"+kind+"_challenge="+url.QueryEscape(code), body, &out)
	if err == nil && out.URL == "" {
		err = invalid
	}
	return out.URL, err
}
