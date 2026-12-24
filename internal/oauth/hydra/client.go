package hydra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"bndspace-auth/internal/problem"
)

type Client struct{ Admin, Public string }

var transport = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type upstreamError int

func (e upstreamError) Error() string { return fmt.Sprintf("Hydra HTTP %d", e) }

func (h Client) call(ctx context.Context, method, path string, input, out any) error {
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

func (h Client) Inspect(ctx context.Context, token string) (Token, error) {
	// A response without "active" says nothing about the token.
	var out struct {
		Token
		Active *bool
	}
	err := h.call(ctx, "POST", "oauth2/introspect", url.Values{"token": {token}}, &out)
	if err != nil {
		return Token{}, err
	}
	if out.Active == nil {
		return Token{}, problem.Unavailable
	}
	r := out.Token
	r.Active = *out.Active
	if !r.Active || r.Sub == "" || r.Client == "" || r.Ext.Ref == "" {
		return r, problem.Denied
	}
	return r, nil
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

func (h Client) Challenge(ctx context.Context, kind, code string) (c Challenge, err error) {
	if code == "" {
		return c, problem.Invalid
	}
	err = h.call(ctx, "GET", "oauth2/auth/requests/"+kind+"?"+kind+"_challenge="+url.QueryEscape(code), nil, &c)
	// Hydra reports expired, unknown and used challenges with these codes.
	// Retrying cannot help, unlike an outage.
	switch err {
	case upstreamError(http.StatusUnauthorized), upstreamError(http.StatusNotFound), upstreamError(http.StatusGone):
		err = problem.Expired
	}
	return
}

func (h Client) AcceptLogin(ctx context.Context, code, sub string, seconds int) (string, error) {
	return h.decide(ctx, "login", code, true, map[string]any{
		"subject": sub, "remember": true, "remember_for": seconds,
	})
}

func (h Client) AcceptConsent(ctx context.Context, code string, scopes []string, ref string) (string, error) {
	return h.decide(ctx, "consent", code, true, map[string]any{
		"grant_scope": scopes, "remember": false,
		"session": map[string]any{"access_token": map[string]string{"grant_ref": ref}},
	})
}

func (h Client) RejectConsent(ctx context.Context, code, message string) (string, error) {
	return h.decide(ctx, "consent", code, false, map[string]any{"error": message, "status_code": 403})
}

func (h Client) decide(ctx context.Context, kind, code string, accept bool, body map[string]any) (string, error) {
	verb := "accept"
	if !accept {
		verb = "reject"
	}
	var out struct {
		URL string `json:"redirect_to"`
	}
	err := h.call(ctx, "PUT", "oauth2/auth/requests/"+kind+"/"+verb+"?"+kind+"_challenge="+url.QueryEscape(code), body, &out)
	if err == nil && out.URL == "" {
		err = problem.Invalid
	}
	return out.URL, err
}

// Registration contains only the fields Hydra needs. Local policy fields
// (trusted and enabled) stay in the authentication application.
type Registration struct {
	ID, Name, Secret, RegistrationID string
	Public                           bool
	Redirects, Scopes                []string
}

var ErrClientMissing = errors.New("Hydra client registration missing")

func (h Client) SaveClient(ctx context.Context, c Registration, create bool) error {
	method := "client_secret_basic"
	if c.Public {
		method = "none"
	}
	grants := []string{"authorization_code"}
	if slices.Contains(c.Scopes, "offline_access") {
		grants = append(grants, "refresh_token")
	}
	body := map[string]any{
		"client_id": c.ID, "client_name": c.Name, "grant_types": grants,
		"redirect_uris": c.Redirects, "response_types": []string{"code"}, "scope": strings.Join(c.Scopes, " "),
		"token_endpoint_auth_method": method,
		"metadata":                   map[string]string{"registration_id": c.RegistrationID},
	}
	if c.Secret != "" {
		body["client_secret"] = c.Secret
	}
	path := "clients/" + url.PathEscape(c.ID)
	if create {
		err := h.call(ctx, "POST", "clients", body, nil)
		if !errors.Is(err, upstreamError(http.StatusConflict)) {
			return err
		}
		// The prior POST may have succeeded despite a lost response. Reconcile
		// only a registration created by this local row.
		var existing struct {
			Metadata struct {
				RegistrationID string `json:"registration_id"`
			}
		}
		if err = h.call(ctx, "GET", path, nil, &existing); err != nil {
			return err
		}
		if c.RegistrationID == "" || existing.Metadata.RegistrationID != c.RegistrationID {
			return problem.Denied
		}
	}
	err := h.call(ctx, "PUT", path, body, nil)
	if !create && errors.Is(err, upstreamError(http.StatusNotFound)) {
		if !c.Public && c.Secret == "" {
			return ErrClientMissing
		}
		return h.call(ctx, "POST", "clients", body, nil)
	}
	return err
}

func (h Client) DeleteClient(ctx context.Context, id string) error {
	return h.call(ctx, "DELETE", "clients/"+url.PathEscape(id), nil, nil)
}

func (h Client) Revoke(ctx context.Context, kind, sub, target string) error {
	path := "oauth2/auth/sessions/"
	switch kind {
	case "login":
		path += "login?subject=" + url.QueryEscape(sub)
	case "session":
		path += "login?sid=" + url.QueryEscape(target)
	case "consent":
		path += "consent?subject=" + url.QueryEscape(sub) + "&client=" + url.QueryEscape(target)
	default:
		return problem.Invalid
	}
	err := h.call(ctx, "DELETE", path, nil, nil)
	if errors.Is(err, upstreamError(404)) {
		return nil
	}
	return err
}

// Exchange returns Hydra's token response or its OAuth refusal. Any other
// response says nothing about the grant and becomes an error.
func (h Client) Exchange(ctx context.Context, f url.Values, authorization string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", h.Public+"/oauth2/token", strings.NewReader(f.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", authorization)
	res, err := transport.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	if res.StatusCode != http.StatusOK {
		var refusal struct{ Error string }
		if res.StatusCode/100 != 4 || res.StatusCode == http.StatusTooManyRequests || json.Unmarshal(data, &refusal) != nil || refusal.Error == "" {
			return 0, nil, upstreamError(res.StatusCode)
		}
	}
	return res.StatusCode, data, nil
}
