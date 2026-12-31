package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kori1c/ecs-controller/internal/store"
)

const (
	testOIDCClient = "ecs panel"
	testOIDCSecret = "s3cret/+ value"
	testOIDCCode   = "one-time-code"
	testOIDCAccess = "access-token-value"
)

// mockOIDC is an OpenID provider whose answers each test can bend.
type mockOIDC struct {
	*httptest.Server
	t             *testing.T
	auth          url.Values // the last authorization request
	discoveryHits int
	tokenHits     int
	down          bool

	editDiscovery func(map[string]any)
	editClaims    func(map[string]any)
	token         http.HandlerFunc
	userinfo      map[string]any
}

func newMockOIDC(t *testing.T) *mockOIDC {
	m := &mockOIDC{t: t, userinfo: map[string]any{"sub": "subject-1", "preferred_username": "alice"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		m.discoveryHits++
		if m.down {
			http.Error(w, "maintenance", http.StatusBadGateway)
			return
		}
		doc := map[string]any{"issuer": m.URL, "authorization_endpoint": m.URL + "/authorize", "token_endpoint": m.URL + "/token", "userinfo_endpoint": m.URL + "/userinfo"}
		if m.editDiscovery != nil {
			m.editDiscovery(doc)
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		m.tokenHits++
		if m.token != nil {
			m.token(w, r)
			return
		}
		user, password, _ := r.BasicAuth()
		verifier := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if r.Method != http.MethodPost || user != url.QueryEscape(testOIDCClient) || password != url.QueryEscape(testOIDCSecret) ||
			r.PostFormValue("grant_type") != "authorization_code" || r.PostFormValue("code") != testOIDCCode ||
			r.PostFormValue("redirect_uri") != m.auth.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(verifier[:]) != m.auth.Get("code_challenge") {
			t.Errorf("unexpected token request")
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{"iss": m.URL, "sub": "subject-1", "aud": []string{testOIDCClient}, "azp": testOIDCClient, "exp": time.Now().Add(time.Hour).Unix(), "nonce": m.auth.Get("nonce")}
		if m.editClaims != nil {
			m.editClaims(claims)
		}
		payload, _ := json.Marshal(claims)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": testOIDCAccess, "token_type": "bearer", "id_token": "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testOIDCAccess {
			t.Errorf("userinfo called without the access token")
		}
		_ = json.NewEncoder(w).Encode(m.userinfo)
	})
	m.Server = httptest.NewTLSServer(mux)
	t.Cleanup(m.Close)
	return m
}

type oidcPanel struct {
	t        *testing.T
	provider *mockOIDC
	store    *store.Store
	srv      *Server
	url      string
	browser  *http.Client
	logs     bytes.Buffer
}

func newOIDCPanel(t *testing.T, initialized bool) *oidcPanel {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if initialized {
		if err := st.SetAdminPassword("correct horse battery"); err != nil {
			t.Fatal(err)
		}
	}
	p := &oidcPanel{t: t, provider: newMockOIDC(t), store: st}
	p.srv = New(st, t.TempDir(), "template.html", "setup-token", nil)
	p.srv.Log = log.New(&p.logs, "", 0)
	panel := httptest.NewServer(p.srv.Handler())
	t.Cleanup(panel.Close)
	p.url = panel.URL
	p.srv.EnableOIDC(OIDCConfig{Issuer: p.provider.URL, ClientID: testOIDCClient, ClientSecret: testOIDCSecret, RedirectURL: panel.URL + oidcCallbackPath, AllowedUsers: []string{"bob", "alice"}})
	p.srv.oidc.client = newOIDCHTTPClient(p.provider.Client().Transport)
	jar, _ := cookiejar.New(nil)
	p.browser = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return p
}

// get requests a panel path and returns the response and its redirect target.
func (p *oidcPanel) get(path string) (*http.Response, string) {
	p.t.Helper()
	resp, err := p.browser.Get(p.url + path)
	if err != nil {
		p.t.Fatal(err)
	}
	resp.Body.Close()
	return resp, resp.Header.Get("Location")
}

// start begins a login and records what the provider would receive.
func (p *oidcPanel) start() {
	p.t.Helper()
	resp, location := p.get(oidcLoginPath)
	target, err := url.Parse(location)
	if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(location, p.provider.URL+"/authorize?") {
		p.t.Fatalf("login start: status=%d location=%q err=%v", resp.StatusCode, location, err)
	}
	p.provider.auth = target.Query()
}

func (p *oidcPanel) finish(query url.Values) (*http.Response, string) {
	p.t.Helper()
	return p.get(oidcCallbackPath + "?" + query.Encode())
}

func (p *oidcPanel) goodCallback() url.Values {
	return url.Values{"code": {testOIDCCode}, "state": {p.provider.auth.Get("state")}, "iss": {p.provider.URL}}
}

func (p *oidcPanel) checkLogin() (bool, string) {
	p.t.Helper()
	resp, err := p.browser.Get(p.url + "/index.php?action=check_login")
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		LoggedIn bool   `json:"logged_in"`
		CSRF     string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		p.t.Fatal(err)
	}
	return body.LoggedIn, body.CSRF
}

func (p *oidcPanel) expectRefused(location, code string) {
	p.t.Helper()
	if location != "/?sso_error="+code {
		p.t.Fatalf("location=%q, want error %q (log %q)", location, code, p.logs.String())
	}
	if loggedIn, _ := p.checkLogin(); loggedIn {
		p.t.Fatal("a refused login created a session")
	}
	for _, secret := range []string{testOIDCCode, testOIDCAccess, testOIDCSecret} {
		if strings.Contains(p.logs.String(), secret) {
			p.t.Fatalf("log leaks a credential: %q", p.logs.String())
		}
	}
}

func responseCookie(resp *http.Response, name string) *http.Cookie {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestOIDCLoginCreatesNormalSession(t *testing.T) {
	p := newOIDCPanel(t, true)
	p.srv.CookieSecure = false
	resp, _ := p.get(oidcLoginPath)
	cookie := responseCookie(resp, oidcStateCookie)
	if cookie == nil || !cookie.HttpOnly || cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 600 {
		t.Fatalf("state cookie=%v", cookie)
	}
	p.start()
	auth := p.provider.auth
	for key, want := range map[string]string{"response_type": "code", "client_id": testOIDCClient, "redirect_uri": p.url + oidcCallbackPath, "scope": "openid profile", "code_challenge_method": "S256"} {
		if auth.Get(key) != want {
			t.Errorf("%s=%q, want %q", key, auth.Get(key), want)
		}
	}
	if auth.Get("state") == "" || auth.Get("nonce") == "" || auth.Get("state") == auth.Get("nonce") {
		t.Fatal("state and nonce must be set and differ")
	}

	resp, location := p.finish(p.goodCallback())
	if resp.StatusCode != http.StatusFound || location != "/" {
		t.Fatalf("status=%d location=%q log=%q", resp.StatusCode, location, p.logs.String())
	}
	if session := responseCookie(resp, "ecs_session"); session == nil || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie=%v", session)
	}
	loggedIn, csrf := p.checkLogin()
	if !loggedIn || csrf == "" {
		t.Fatalf("logged_in=%v csrf=%q", loggedIn, csrf)
	}
	logout := postJSON(t, p.browser, p.url+"/index.php?action=logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	logout.Body.Close()
	if logout.StatusCode != http.StatusOK {
		t.Fatalf("the CSRF token was not accepted: %d", logout.StatusCode)
	}
	if p.provider.discoveryHits != 1 {
		t.Fatalf("discovery hits=%d, want a cached document", p.provider.discoveryHits)
	}

	// The state is single use, even for a browser that kept its cookie.
	_, location = p.finish(p.goodCallback())
	p.expectRefused(location, oidcErrState)
}

func TestOIDCStateIsSingleUseOnTheServer(t *testing.T) {
	p := newOIDCPanel(t, true)
	resp, location := p.get(oidcLoginPath)
	kept := responseCookie(resp, oidcStateCookie)
	target, _ := url.Parse(location)
	p.provider.auth = target.Query()
	if _, location := p.finish(p.goodCallback()); location != "/" {
		t.Fatalf("location=%q", location)
	}
	req, _ := http.NewRequest(http.MethodGet, p.url+oidcCallbackPath+"?"+p.goodCallback().Encode(), nil)
	req.AddCookie(&http.Cookie{Name: kept.Name, Value: kept.Value})
	replay, err := (&http.Client{CheckRedirect: p.browser.CheckRedirect}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	replay.Body.Close()
	if got := replay.Header.Get("Location"); got != "/?sso_error="+oidcErrState || p.provider.tokenHits != 1 {
		t.Fatalf("replay location=%q token hits=%d", got, p.provider.tokenHits)
	}
}

func TestOIDCCookiesFollowSecureSetting(t *testing.T) {
	p := newOIDCPanel(t, true)
	p.srv.CookieSecure = true
	resp, _ := p.get(oidcLoginPath)
	if cookie := responseCookie(resp, oidcStateCookie); cookie == nil || !cookie.Secure {
		t.Fatalf("state cookie=%v", cookie)
	}
}

func TestOIDCCallbackRejectsBadRequests(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(url.Values)
		want string
	}{
		{"wrong state", func(q url.Values) { q.Set("state", "other") }, oidcErrState},
		{"missing state", func(q url.Values) { q.Del("state") }, oidcErrState},
		{"other issuer", func(q url.Values) { q.Set("iss", "https://evil.example") }, oidcErrInvalid},
		{"missing code", func(q url.Values) { q.Del("code") }, oidcErrInvalid},
		{"provider error", func(q url.Values) {
			q.Set("error", "access_denied")
			q.Set("error_description", "<script>")
		}, oidcErrDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newOIDCPanel(t, true)
			p.start()
			query := p.goodCallback()
			test.edit(query)
			_, location := p.finish(query)
			p.expectRefused(location, test.want)
			if p.provider.tokenHits != 0 {
				t.Fatal("the code was exchanged for a bad callback")
			}
			// A failed attempt also spends the state.
			_, location = p.finish(p.goodCallback())
			p.expectRefused(location, oidcErrState)
		})
	}
	t.Run("no cookie", func(t *testing.T) {
		p := newOIDCPanel(t, true)
		p.start()
		p.browser.Jar, _ = cookiejar.New(nil)
		_, location := p.finish(p.goodCallback())
		p.expectRefused(location, oidcErrState)
	})
}

func TestOIDCRejectsBadIdentity(t *testing.T) {
	claim := func(key string, value any) func(*mockOIDC) {
		return func(m *mockOIDC) { m.editClaims = func(c map[string]any) { c[key] = value } }
	}
	for _, test := range []struct {
		name string
		edit func(*mockOIDC)
		want string
	}{
		{"nonce", claim("nonce", "other"), oidcErrInvalid},
		{"audience", claim("aud", "other"), oidcErrInvalid},
		{"authorized party", claim("azp", "other"), oidcErrInvalid},
		{"extra audience without azp", func(m *mockOIDC) {
			m.editClaims = func(c map[string]any) { delete(c, "azp"); c["aud"] = []string{testOIDCClient, "other"} }
		}, oidcErrInvalid},
		{"issuer", claim("iss", "https://evil.example"), oidcErrInvalid},
		{"expired", claim("exp", time.Now().Add(-time.Hour).Unix()), oidcErrInvalid},
		{"no expiry", func(m *mockOIDC) { m.editClaims = func(c map[string]any) { delete(c, "exp") } }, oidcErrInvalid},
		{"no subject", func(m *mockOIDC) {
			m.editClaims = func(c map[string]any) { delete(c, "sub") }
			m.userinfo = map[string]any{"preferred_username": "alice"}
		}, oidcErrInvalid},
		{"userinfo subject", func(m *mockOIDC) { m.userinfo["sub"] = "subject-2" }, oidcErrInvalid},
		{"user not allowed", func(m *mockOIDC) { m.userinfo["preferred_username"] = "mallory" }, oidcErrForbidden},
		{"username case", func(m *mockOIDC) { m.userinfo["preferred_username"] = "Alice" }, oidcErrForbidden},
		{"no username", func(m *mockOIDC) { delete(m.userinfo, "preferred_username") }, oidcErrForbidden},
		{"token error", func(m *mockOIDC) {
			m.token = func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "echo "+r.PostFormValue("code"), http.StatusBadRequest)
			}
		}, oidcErrUnavailable},
		{"token redirect", func(m *mockOIDC) {
			m.token = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Has("again") {
					t.Error("the token redirect was followed")
				}
				http.Redirect(w, r, "/token?again=1", http.StatusTemporaryRedirect)
			}
		}, oidcErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newOIDCPanel(t, true)
			test.edit(p.provider)
			p.start()
			_, location := p.finish(p.goodCallback())
			p.expectRefused(location, test.want)
		})
	}
	t.Run("single audience without azp is accepted", func(t *testing.T) {
		p := newOIDCPanel(t, true)
		p.provider.editClaims = func(c map[string]any) { delete(c, "azp"); c["aud"] = testOIDCClient }
		p.start()
		if _, location := p.finish(p.goodCallback()); location != "/" {
			t.Fatalf("location=%q log=%q", location, p.logs.String())
		}
	})
}

func TestOIDCProviderOutageLeavesPasswordLogin(t *testing.T) {
	p := newOIDCPanel(t, true)
	p.provider.down = true
	_, location := p.get(oidcLoginPath)
	p.expectRefused(location, oidcErrUnavailable)

	resp := postJSON(t, p.browser, p.url+"/index.php?action=login", map[string]any{"password": "correct horse battery"}, nil)
	resp.Body.Close()
	if loggedIn, _ := p.checkLogin(); !loggedIn {
		t.Fatal("password login must work while the provider is down")
	}

	// The failure is not cached.
	p.provider.down = false
	p.start()

	unreachable := newOIDCPanel(t, true)
	unreachable.provider.Close()
	_, location = unreachable.get(oidcLoginPath)
	unreachable.expectRefused(location, oidcErrUnavailable)
}

func TestOIDCRejectsBadDiscovery(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"issuer":           func(d map[string]any) { d["issuer"] = "https://evil.example" },
		"plain token":      func(d map[string]any) { d["token_endpoint"] = "http://idp.example/token" },
		"missing userinfo": func(d map[string]any) { delete(d, "userinfo_endpoint") },
		"plain authorize":  func(d map[string]any) { d["authorization_endpoint"] = "http://idp.example/authorize" },
	} {
		t.Run(name, func(t *testing.T) {
			p := newOIDCPanel(t, true)
			p.provider.editDiscovery = edit
			_, location := p.get(oidcLoginPath)
			p.expectRefused(location, oidcErrUnavailable)
		})
	}
}

func TestOIDCRefusesBeforeSetup(t *testing.T) {
	p := newOIDCPanel(t, false)
	for _, path := range []string{oidcLoginPath, oidcCallbackPath + "?code=x&state=y"} {
		_, location := p.get(path)
		p.expectRefused(location, oidcErrSetup)
	}
	if p.provider.discoveryHits != 0 {
		t.Fatal("the provider was contacted before setup")
	}
}

func TestOIDCStatusAndDisabledRoutes(t *testing.T) {
	p := newOIDCPanel(t, true)
	status := func() any {
		resp, err := p.browser.Get(p.url + "/index.php?action=check_init")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return body["oidc"]
	}
	if got := status(); got != true {
		t.Fatalf("oidc=%v, want true", got)
	}
	p.srv.oidc = nil
	if got := status(); got != false {
		t.Fatalf("oidc=%v, want false", got)
	}
	for _, path := range []string{oidcLoginPath, oidcCallbackPath} {
		if resp, _ := p.get(path); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s status=%d while off", path, resp.StatusCode)
		}
	}
}

func TestOIDCConfigFromEnv(t *testing.T) {
	full := map[string]string{"OIDC_ISSUER": "https://auth.example.com", "OIDC_CLIENT_ID": "id", "OIDC_CLIENT_SECRET": "hidden-value", "OIDC_REDIRECT_URL": "https://ecs.example.com/oidc/callback", "OIDC_ALLOWED_USERS": " alice, ,bob "}
	load := func(changes map[string]string) (*OIDCConfig, error) {
		return OIDCConfigFromEnv(func(key string) string {
			if value, ok := changes[key]; ok {
				return value
			}
			return full[key]
		})
	}
	cfg, err := load(nil)
	if err != nil || cfg == nil || strings.Join(cfg.AllowedUsers, "|") != "alice|bob" {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	if cfg, err := OIDCConfigFromEnv(func(string) string { return "" }); cfg != nil || err != nil {
		t.Fatalf("unset: cfg=%v err=%v", cfg, err)
	}
	cfg, err = load(map[string]string{"OIDC_CLIENT_ID": "", "OIDC_ALLOWED_USERS": " "})
	if cfg != nil || err == nil || !strings.Contains(err.Error(), "OIDC_CLIENT_ID") || !strings.Contains(err.Error(), "OIDC_ALLOWED_USERS") || strings.Contains(err.Error(), "OIDC_ISSUER") || strings.Contains(err.Error(), "hidden-value") {
		t.Fatalf("partial: cfg=%v err=%v", cfg, err)
	}
	for key, value := range map[string]string{"OIDC_ISSUER": "http://auth.example.com", "OIDC_REDIRECT_URL": "https://ecs.example.com/", "OIDC_ALLOWED_USERS": ","} {
		if cfg, err := load(map[string]string{key: value}); cfg != nil || err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s=%q: cfg=%v err=%v", key, value, cfg, err)
		}
	}
}

func TestOIDCStartsWriteNoRows(t *testing.T) {
	p := newOIDCPanel(t, true)
	changes := func() (total int) {
		// Counts every row written on the store's single connection.
		if err := p.store.DB.QueryRow(`SELECT total_changes()`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		return total
	}
	before := changes()
	for range 500 {
		p.start()
	}
	if after := changes(); after != before {
		t.Fatalf("anonymous login starts wrote %d rows", after-before)
	}
	if len(p.srv.oidc.consumed) != 0 {
		t.Fatalf("anonymous login starts left %d records in memory", len(p.srv.oidc.consumed))
	}
	if _, location := p.finish(p.goodCallback()); location != "/" {
		t.Fatalf("location=%q log=%q", location, p.logs.String())
	}
}

func TestOIDCStateCookieMustBeSealedAndFresh(t *testing.T) {
	pending := oidcPending{State: "known", Nonce: "known", Verifier: "known", Expires: time.Now().Add(time.Minute).Unix()}
	plain, _ := json.Marshal(pending)
	for name, cookie := range map[string]func(*oidcProvider) string{
		"plain JSON": func(*oidcProvider) string { return base64.RawURLEncoding.EncodeToString(plain) },
		"not base64": func(*oidcProvider) string { return "ENC1!" },
		"too short":  func(*oidcProvider) string { return "AAAA" },
		"another key": func(*oidcProvider) string {
			v, _ := (&oidcProvider{aead: newOIDCStateAEAD()}).sealPending(pending)
			return v
		},
		"tampered": func(o *oidcProvider) string {
			v, _ := o.sealPending(pending)
			raw, _ := base64.RawURLEncoding.DecodeString(v)
			raw[len(raw)/2] ^= 1
			return base64.RawURLEncoding.EncodeToString(raw)
		},
		"expired": func(o *oidcProvider) string {
			old := pending
			old.Expires = time.Now().Add(-time.Second).Unix()
			v, _ := o.sealPending(old)
			return v
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newOIDCPanel(t, true)
			req, _ := http.NewRequest(http.MethodGet, p.url+oidcCallbackPath+"?code="+testOIDCCode+"&state=known", nil)
			req.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: cookie(p.srv.oidc)})
			resp, err := p.browser.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			p.expectRefused(resp.Header.Get("Location"), oidcErrState)
			if p.provider.tokenHits != 0 {
				t.Fatal("the code was exchanged for a bad cookie")
			}
		})
	}
}

func TestOIDCConsumedStatesAreBounded(t *testing.T) {
	p := &oidcProvider{consumed: map[string]time.Time{}}
	now := time.Now()
	login := func(i int) oidcPending {
		return oidcPending{State: strconv.Itoa(i), Expires: now.Add(oidcStateTTL).Unix()}
	}
	for i := range oidcMaxConsumed + 50 {
		if !p.consume(login(i), now) {
			t.Fatalf("first use of %d refused", i)
		}
	}
	if len(p.consumed) != oidcMaxConsumed || len(p.consumedOrder) != oidcMaxConsumed {
		t.Fatalf("records=%d order=%d, want %d", len(p.consumed), len(p.consumedOrder), oidcMaxConsumed)
	}
	if p.consume(login(oidcMaxConsumed+49), now) {
		t.Fatal("a used state was accepted again")
	}
	later := now.Add(oidcStateTTL + time.Second)
	if !p.consume(oidcPending{State: "new", Expires: later.Add(oidcStateTTL).Unix()}, later) || len(p.consumed) != 1 {
		t.Fatalf("expired records were kept: %d", len(p.consumed))
	}
}
