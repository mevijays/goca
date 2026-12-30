package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The sign-in page is the one page a signed-out visitor always sees, and it
// has to work without JavaScript: the form posts plainly, and the theme and
// password-reveal buttons are inert extras hidden until app.js runs.
func TestLoginPageLayout(t *testing.T) {
	h := newHarness(t)
	rec := h.get("/login", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`class="auth"`, `class="auth-aside"`, `method="post" action="/login"`,
		`name="csrf_token"`, `name="username"`, `name="password"`, `data-reveal="password"`,
		`data-theme-toggle`, `href="/tools/ssl"`, `class="plain"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("login page is missing %q", want)
		}
	}
	if strings.Contains(body, `class="topbar"`) {
		t.Error("the sign-in page should not show the app's top bar")
	}
}

// theme.js has to load in <head>, before the body paints, or a viewer who
// chose dark sees a light flash on every page. It must be an external file:
// the CSP blocks inline scripts.
func TestThemeScriptLoadsBeforePaint(t *testing.T) {
	h := newHarness(t)
	body := h.get("/login", nil).Body.String()
	head := body[:strings.Index(body, "</head>")]
	m := regexp.MustCompile(`<script src="(/static/theme\.js\?v=[0-9a-f]+)"></script>`).FindStringSubmatch(head)
	if m == nil {
		t.Fatalf("theme.js is not loaded in <head>:\n%s", head)
	}
	rec := h.do(httptest.NewRequest(http.MethodGet, m[1], nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "goca-theme") {
		t.Fatalf("theme.js not served: %d", rec.Code)
	}
}

// A failed sign-in must still show its reason, in the new alert box.
func TestLoginPageShowsFailureReason(t *testing.T) {
	h := newHarness(t)
	csrf := ""
	page := h.do(httptest.NewRequest(http.MethodGet, "/login", nil))
	var csrfCookies []*http.Cookie
	for _, c := range page.Result().Cookies() {
		csrfCookies = append(csrfCookies, c)
		if c.Name == csrfCookie {
			csrf = c.Value
		}
	}
	rec := h.postForm("/login", csrfCookies, csrf, url.Values{"username": {"admin"}, "password": {"not-the-password"}})
	body := rec.Body.String()
	if !strings.Contains(body, `class="auth-alert" role="alert"`) || !strings.Contains(body, "Invalid username or password.") {
		t.Fatalf("failure reason not shown (status %d):\n%s", rec.Code, body)
	}
}
