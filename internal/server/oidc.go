package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	oidcLoginPath    = "/oidc/login"
	oidcCallbackPath = "/oidc/callback"
	oidcStateCookie  = "ecs_oidc_state"
	oidcStateTTL     = 10 * time.Minute
	oidcHTTPTimeout  = 8 * time.Second
	oidcClockSkew    = time.Minute
	oidcMaxResponse  = 1 << 20
	oidcMaxConsumed  = 10000

	// Fixed codes for the login page, which maps them to messages. Nothing the
	// provider or the browser sends ever reaches the redirect.
	oidcErrSetup       = "setup"
	oidcErrState       = "state"
	oidcErrDenied      = "denied"
	oidcErrUnavailable = "unavailable"
	oidcErrInvalid     = "invalid"
	oidcErrForbidden   = "forbidden"
	oidcErrInternal    = "internal"
)

// OIDCConfig enables single sign-on through an OpenID Connect provider.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AllowedUsers []string
}

// OIDCConfigFromEnv reads the OIDC_* variables. It returns nil without an error
// when none is set, and an error naming the variables (never their values) when
// the configuration is incomplete or invalid.
func OIDCConfigFromEnv(getenv func(string) string) (*OIDCConfig, error) {
	names := []string{"OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URL", "OIDC_ALLOWED_USERS"}
	values := make(map[string]string, len(names))
	var missing []string
	for _, name := range names {
		if values[name] = strings.TrimSpace(getenv(name)); values[name] == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == len(names) {
		return nil, nil
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("缺少 %s", strings.Join(missing, "、"))
	}
	cfg := &OIDCConfig{Issuer: values["OIDC_ISSUER"], ClientID: values["OIDC_CLIENT_ID"], ClientSecret: values["OIDC_CLIENT_SECRET"], RedirectURL: values["OIDC_REDIRECT_URL"]}
	for _, user := range strings.Split(values["OIDC_ALLOWED_USERS"], ",") {
		if user = strings.TrimSpace(user); user != "" {
			cfg.AllowedUsers = append(cfg.AllowedUsers, user)
		}
	}
	if len(cfg.AllowedUsers) == 0 {
		return nil, errors.New("OIDC_ALLOWED_USERS 没有有效的用户名")
	}
	if issuer, err := url.Parse(cfg.Issuer); err != nil || !isHTTPSURL(cfg.Issuer) || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("OIDC_ISSUER 必须是 https 地址")
	}
	redirect, err := url.Parse(cfg.RedirectURL)
	if err != nil || (redirect.Scheme != "https" && redirect.Scheme != "http") || redirect.Host == "" || redirect.RawQuery != "" || redirect.Fragment != "" || !strings.HasSuffix(redirect.Path, oidcCallbackPath) {
		return nil, errors.New("OIDC_REDIRECT_URL 必须是以 " + oidcCallbackPath + " 结尾的完整地址")
	}
	return cfg, nil
}

type oidcEndpoints struct {
	Issuer   string `json:"issuer"`
	Auth     string `json:"authorization_endpoint"`
	Token    string `json:"token_endpoint"`
	Userinfo string `json:"userinfo_endpoint"`
}

type oidcProvider struct {
	OIDCConfig
	client *http.Client
	aead   cipher.AEAD // seals the state cookie

	mu            sync.Mutex
	endpoints     *oidcEndpoints
	consumed      map[string]time.Time // states that already had their callback
	consumedOrder []string             // the same states, oldest first
}

// oidcPending is one login in progress. It lives only in the browser's sealed
// cookie, so starting a login costs the server no storage.
type oidcPending struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Expires  int64  `json:"exp"`
}

// EnableOIDC turns single sign-on on. It does not contact the provider, so an
// outage there cannot affect startup or the other login methods.
func (s *Server) EnableOIDC(cfg OIDCConfig) {
	s.oidc = &oidcProvider{OIDCConfig: cfg, client: newOIDCHTTPClient(http.DefaultTransport), aead: newOIDCStateAEAD(), consumed: map[string]time.Time{}}
}

// newOIDCStateAEAD uses a fresh key per process. A restart ends the logins in
// progress, which also means forgetting the consumed states is harmless.
func newOIDCStateAEAD() cipher.AEAD {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func newOIDCHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   oidcHTTPTimeout,
		// A redirect could carry the client secret or access token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.error(w, http.StatusMethodNotAllowed, "请求方法不支持")
		return
	}
	if !s.Store.IsInitialized() {
		oidcFail(w, r, oidcErrSetup)
		return
	}
	endpoints, err := s.oidc.discover(r.Context())
	if err != nil {
		s.Log.Printf("oidc discovery failed: %v", err)
		oidcFail(w, r, oidcErrUnavailable)
		return
	}
	target, err := url.Parse(endpoints.Auth)
	if err != nil {
		oidcFail(w, r, oidcErrUnavailable)
		return
	}
	pending := oidcPending{State: randomToken(32), Nonce: randomToken(32), Verifier: randomToken(32), Expires: time.Now().Add(oidcStateTTL).Unix()}
	sealed, err := s.oidc.sealPending(pending)
	if err != nil {
		oidcFail(w, r, oidcErrInternal)
		return
	}
	s.setOIDCStateCookie(w, sealed, int(oidcStateTTL/time.Second))

	challenge := sha256.Sum256([]byte(pending.Verifier))
	query := target.Query()
	query.Set("response_type", "code")
	query.Set("client_id", s.oidc.ClientID)
	query.Set("redirect_uri", s.oidc.RedirectURL)
	query.Set("scope", "openid profile")
	query.Set("state", pending.State)
	query.Set("nonce", pending.Nonce)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	query.Set("code_challenge_method", "S256")
	target.RawQuery = query.Encode()
	oidcRedirect(w, r, target.String())
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.error(w, http.StatusMethodNotAllowed, "请求方法不支持")
		return
	}
	if !s.Store.IsInitialized() {
		oidcFail(w, r, oidcErrSetup)
		return
	}
	pending, ok := s.consumeOIDCState(w, r)
	query := r.URL.Query()
	if !ok || !constantEqual(query.Get("state"), pending.State) {
		oidcFail(w, r, oidcErrState)
		return
	}
	// RFC 9207: a response naming another issuer is a mix-up.
	if query.Has("iss") && query.Get("iss") != s.oidc.Issuer {
		oidcFail(w, r, oidcErrInvalid)
		return
	}
	if query.Has("error") {
		oidcFail(w, r, oidcErrDenied)
		return
	}
	code := query.Get("code")
	if code == "" {
		oidcFail(w, r, oidcErrInvalid)
		return
	}
	username, failure, err := s.oidc.authenticate(r.Context(), code, pending)
	if err != nil {
		s.Log.Printf("oidc login failed: %v", err)
		oidcFail(w, r, failure)
		return
	}
	if !slices.Contains(s.oidc.AllowedUsers, username) {
		s.Log.Printf("oidc login refused: user is not in OIDC_ALLOWED_USERS")
		oidcFail(w, r, oidcErrForbidden)
		return
	}
	s.Store.ClearLoginFailures(remoteIP(r))
	// The session cookie is SameSite=Lax, so the browser sends it on the
	// top-level redirect that follows this cross-site navigation.
	s.createSession(w)
	oidcRedirect(w, r, "/")
}

// authenticate exchanges the code and returns the verified preferred_username.
// Errors never contain the code, tokens, the secret or provider text.
func (p *oidcProvider) authenticate(ctx context.Context, code string, pending oidcPending) (username, failure string, err error) {
	endpoints, err := p.discover(ctx)
	if err != nil {
		return "", oidcErrUnavailable, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.RedirectURL},
		"code_verifier": {pending.Verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoints.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", oidcErrInternal, errors.New("token request could not be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// RFC 6749 2.3.1: both parts are form-encoded before Basic encoding.
	req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(p.ClientSecret))
	var tokens struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		IDToken     string `json:"id_token"`
	}
	if err := p.fetchJSON(req, "token", &tokens); err != nil {
		return "", oidcErrUnavailable, err
	}
	if tokens.AccessToken == "" || !strings.EqualFold(tokens.TokenType, "bearer") {
		return "", oidcErrInvalid, errors.New("token response has no bearer access token")
	}
	subject, err := p.verifyIDToken(tokens.IDToken, pending.Nonce, time.Now())
	if err != nil {
		return "", oidcErrInvalid, err
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoints.Userinfo, nil)
	if err != nil {
		return "", oidcErrInternal, errors.New("userinfo request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	var user struct {
		Subject  string `json:"sub"`
		Username string `json:"preferred_username"`
	}
	if err := p.fetchJSON(req, "userinfo", &user); err != nil {
		return "", oidcErrUnavailable, err
	}
	if user.Subject != subject {
		return "", oidcErrInvalid, errors.New("userinfo subject does not match the ID token")
	}
	return user.Username, "", nil
}

// verifyIDToken checks the claims and returns the subject. The signature is not
// checked: the token comes straight from the token endpoint over verified TLS,
// which OpenID Connect Core 3.1.3.7 accepts in place of a signature check.
func (p *oidcProvider) verifyIDToken(token, nonce string, now time.Time) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("ID token is missing or malformed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("ID token is missing or malformed")
	}
	var claims struct {
		Issuer   string       `json:"iss"`
		Subject  string       `json:"sub"`
		Audience oidcAudience `json:"aud"`
		Party    *string      `json:"azp"`
		Expires  float64      `json:"exp"`
		Nonce    string       `json:"nonce"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", errors.New("ID token claims are malformed")
	}
	switch {
	case claims.Issuer != p.Issuer:
		return "", errors.New("ID token issuer mismatch")
	case !slices.Contains(claims.Audience, p.ClientID):
		return "", errors.New("ID token audience mismatch")
	case claims.Party != nil && *claims.Party != p.ClientID, claims.Party == nil && len(claims.Audience) > 1:
		return "", errors.New("ID token authorized party mismatch")
	case float64(now.Add(-oidcClockSkew).Unix()) >= claims.Expires:
		return "", errors.New("ID token has expired")
	case !constantEqual(claims.Nonce, nonce):
		return "", errors.New("ID token nonce mismatch")
	case claims.Subject == "":
		return "", errors.New("ID token has no subject")
	}
	return claims.Subject, nil
}

// oidcAudience accepts both forms of the aud claim: one string or a list.
type oidcAudience []string

func (a *oidcAudience) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*a = oidcAudience{one}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(a))
}

// discover returns the provider's endpoints. Only a valid answer is cached, so
// logins recover by themselves after an outage.
func (p *oidcProvider) discover(ctx context.Context) (*oidcEndpoints, error) {
	p.mu.Lock()
	cached := p.endpoints
	p.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, errors.New("discovery request could not be built")
	}
	var found oidcEndpoints
	if err := p.fetchJSON(req, "discovery", &found); err != nil {
		return nil, err
	}
	if found.Issuer != p.Issuer {
		return nil, errors.New("discovery issuer does not equal OIDC_ISSUER")
	}
	if !isHTTPSURL(found.Auth) || !isHTTPSURL(found.Token) || !isHTTPSURL(found.Userinfo) {
		return nil, errors.New("discovery endpoints are missing or not https")
	}
	p.mu.Lock()
	p.endpoints = &found
	p.mu.Unlock()
	return &found, nil
}

func (p *oidcProvider) fetchJSON(req *http.Request, stage string, target any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s request failed: %w", stage, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s request returned HTTP %d", stage, resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, oidcMaxResponse)).Decode(target) != nil {
		return fmt.Errorf("%s response is not valid JSON", stage)
	}
	return nil
}

// consumeOIDCState takes the pending login out of the cookie and marks it used,
// so every attempt gets one callback, whether it succeeds or not.
func (s *Server) consumeOIDCState(w http.ResponseWriter, r *http.Request) (oidcPending, bool) {
	cookie, err := r.Cookie(oidcStateCookie)
	if err != nil || cookie.Value == "" {
		return oidcPending{}, false
	}
	s.setOIDCStateCookie(w, "", -1)
	now := time.Now()
	pending, ok := s.oidc.openPending(cookie.Value, now)
	if !ok || !s.oidc.consume(pending, now) {
		return oidcPending{}, false
	}
	return pending, true
}

func (p *oidcProvider) sealPending(pending oidcPending) (string, error) {
	data, err := json.Marshal(pending)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(p.aead.Seal(nil, nil, data, nil)), nil
}

func (p *oidcProvider) openPending(value string, now time.Time) (oidcPending, bool) {
	var pending oidcPending
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return oidcPending{}, false
	}
	data, err := p.aead.Open(nil, nil, sealed, nil)
	if err != nil || json.Unmarshal(data, &pending) != nil || pending.State == "" || now.Unix() >= pending.Expires {
		return oidcPending{}, false
	}
	return pending, true
}

// consume reports whether this is the first callback for the login. The record
// is bounded: when full it drops the oldest state, whose authorization code the
// provider still accepts only once.
func (p *oidcProvider) consume(pending oidcPending, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, used := p.consumed[pending.State]; used {
		return false
	}
	for len(p.consumedOrder) > 0 {
		oldest := p.consumedOrder[0]
		if len(p.consumedOrder) < oidcMaxConsumed && now.Before(p.consumed[oldest]) {
			break
		}
		delete(p.consumed, oldest)
		p.consumedOrder = p.consumedOrder[1:]
	}
	p.consumed[pending.State] = time.Unix(pending.Expires, 0)
	p.consumedOrder = append(p.consumedOrder, pending.State)
	return true
}

func (s *Server) setOIDCStateCookie(w http.ResponseWriter, value string, maxAge int) {
	// Lax, not Strict: the callback is a cross-site top-level navigation.
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: value, Path: "/", HttpOnly: true, Secure: s.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func oidcFail(w http.ResponseWriter, r *http.Request, code string) {
	oidcRedirect(w, r, "/?sso_error="+code)
}

func oidcRedirect(w http.ResponseWriter, r *http.Request, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target, http.StatusFound)
}

func constantEqual(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}
