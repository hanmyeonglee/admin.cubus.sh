package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cubus.sh/admin/internal/auth"
	"cubus.sh/admin/internal/clients"
	"cubus.sh/admin/internal/config"
	"cubus.sh/admin/internal/store"
)

func TestAdminWebEndToEndProxyAuditCSRFAndSSE(t *testing.T) {
	// Mock artifact internal :9090 Admin API
	var deletedID string
	artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-artifact-secret" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "artifact",
				"version":      "0.2.0",
				"capabilities": []string{"users", "settings", "artifacts"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/users/u-123/approve":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "u-123", "status": "active"})
		case r.Method == http.MethodPatch && r.URL.Path == "/admin/v1/settings":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/artifacts/art-99":
			deletedID = "art-99"
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": "art-99"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer artSrv.Close()

	// Mock ops-agent
	opsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ops/v1/system":
			_ = json.NewEncoder(w).Encode(map[string]any{"cpu": map[string]any{"usage_pct": 14.2}, "history": []any{}})
		case "/ops/v1/containers":
			_ = json.NewEncoder(w).Encode(map[string]any{"containers": []map[string]any{{"service": "artifact", "state": "running"}}})
		case "/ops/v1/services":
			_ = json.NewEncoder(w).Encode(map[string]any{"services": []any{}})
		case "/ops/v1/logs/search":
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": []map[string]any{{"service": "artifact", "level": "info", "message": "boot ok"}}, "count": 1})
		case "/ops/v1/logs/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"service\":\"artifact\",\"message\":\"live line\"}\n\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer opsSrv.Close()

	// Mock db-broker read-only stats
	dbStatsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"server_version": "18.7", "databases": []any{}})
	}))
	defer dbStatsSrv.Close()

	pfx := netip.MustParsePrefix("127.0.0.0/8")
	cfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		OpsAgentURL:      opsSrv.URL,
		DBStatsURL:       dbStatsSrv.URL,
		ServiceTokens:    map[string]string{"artifact": "tok-artifact-secret"},
		StaticServices:   map[string]string{"artifact": artSrv.URL},
	}

	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), cfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opsCli := clients.NewOpsClient(cfg.OpsAgentURL, "")
	dbStatsCli := clients.NewDBStatsClient(cfg.DBStatsURL)
	svcCli := clients.NewServiceClient(cfg, opsCli)
	srv, err := New(cfg, st, authenticator, opsCli, dbStatsCli, svcCli, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Non-loopback peer rejected in dev mode.
	badPeer := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	badPeer.RemoteAddr = "203.0.113.5:50000"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPeer)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback dev peer, got %d", badRec.Code)
	}

	// 2. GET / returns SSR page with strict CSP, X-Frame-Options: DENY, and CSRF cookie.
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.RemoteAddr = "127.0.0.1:50001"
	homeRec := httptest.NewRecorder()
	h.ServeHTTP(homeRec, homeReq)
	if homeRec.Code != http.StatusOK || homeRec.Header().Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(homeRec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("unexpected home response: %d headers=%v", homeRec.Code, homeRec.Header())
	}
	csrfCookie := homeRec.Result().Cookies()[0]

	// 3. GET /api/overview combines system, containers, db_stats, and discovered services.
	ovReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	ovReq.RemoteAddr = "127.0.0.1:50002"
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK || !strings.Contains(ovRec.Body.String(), `"server_version":"18.7"`) {
		t.Fatalf("unexpected overview: %d %s", ovRec.Code, ovRec.Body.String())
	}

	// 4. Write without CSRF fails with 403 and MUST NOT emit Set-Cookie (no CSRF cookie desync);
	//    cross-site write fails with 403.
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/services/artifact/users/u-123/approve", nil)
	noCSRF.RemoteAddr = "127.0.0.1:50003"
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}
	if len(noCSRFRec.Result().Cookies()) != 0 {
		t.Fatalf("rejected 403 write unexpectedly mutated cookies: %+v", noCSRFRec.Result().Cookies())
	}

	xSite := httptest.NewRequest(http.MethodPost, "/api/services/artifact/users/u-123/approve", nil)
	xSite.RemoteAddr = "127.0.0.1:50003"
	xSite.AddCookie(csrfCookie)
	xSite.Header.Set("X-CSRF-Token", csrfCookie.Value)
	xSite.Header.Set("Origin", "https://evil.example")
	xSite.Header.Set("Sec-Fetch-Site", "cross-site")
	xSiteRec := httptest.NewRecorder()
	h.ServeHTTP(xSiteRec, xSite)
	if xSiteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site write, got %d", xSiteRec.Code)
	}

	// Form-body csrf_token fallback is restricted strictly to POST /logout, not /api/* writes.
	formAPIBypass := httptest.NewRequest(http.MethodPost, "/api/services/artifact/users/u-123/approve", strings.NewReader("csrf_token="+url.QueryEscape(csrfCookie.Value)))
	formAPIBypass.RemoteAddr = "127.0.0.1:50003"
	formAPIBypass.AddCookie(csrfCookie)
	formAPIBypass.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formAPIBypass.Header.Set("Origin", "http://127.0.0.1:8000")
	formAPIBypassRec := httptest.NewRecorder()
	h.ServeHTTP(formAPIBypassRec, formAPIBypass)
	if formAPIBypassRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when /api write omits X-CSRF-Token header, got %d", formAPIBypassRec.Code)
	}

	// 5. Valid mutations succeed and append audit_logs rows.
	doWrite := func(method, path string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:50004"
		req.AddCookie(csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfCookie.Value)
		req.Header.Set("Origin", "http://127.0.0.1:8000")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := doWrite(http.MethodPost, "/api/services/artifact/users/u-123/approve", ""); rec.Code != http.StatusOK {
		t.Fatalf("approve failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodPatch, "/api/services/artifact/settings", `{"max_upload_mb":25}`); rec.Code != http.StatusOK {
		t.Fatalf("settings patch failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodDelete, "/api/services/artifact/artifacts/art-99", ""); rec.Code != http.StatusOK || deletedID != "art-99" {
		t.Fatalf("artifact delete failed: %d %s", rec.Code, rec.Body.String())
	}

	// Traversal ID rejected with 400.
	if rec := doWrite(http.MethodDelete, "/api/services/artifact/artifacts/bad%2Fid", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad artifact ID, got %d", rec.Code)
	}

	// Audit log contains all 3 mutations.
	audReq := httptest.NewRequest(http.MethodGet, "/api/audit?service=artifact", nil)
	audReq.RemoteAddr = "127.0.0.1:50005"
	audRec := httptest.NewRecorder()
	h.ServeHTTP(audRec, audReq)
	var audResp struct {
		AuditLogs []store.AuditLog `json:"audit_logs"`
	}
	if err := json.Unmarshal(audRec.Body.Bytes(), &audResp); err != nil || len(audResp.AuditLogs) != 3 {
		t.Fatalf("expected 3 audit log entries, got %d err=%v body=%s", len(audResp.AuditLogs), err, audRec.Body.String())
	}

	// 6. SSE log stream proxy forwards upstream data frames cleanly.
	streamReq := httptest.NewRequest(http.MethodGet, "/api/logs/stream?service=artifact", nil)
	streamReq.RemoteAddr = "127.0.0.1:50006"
	streamRec := httptest.NewRecorder()
	h.ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusOK || !strings.Contains(streamRec.Body.String(), "live line") ||
		streamRec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected SSE stream response: %d headers=%v body=%q", streamRec.Code, streamRec.Header(), streamRec.Body.String())
	}

	// 7. SSE metrics stream returns 200 text/event-stream and closes cleanly on client cancel.
	mCtx, mCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer mCancel()
	mReq := httptest.NewRequest(http.MethodGet, "/api/stream/metrics", nil).WithContext(mCtx)
	mReq.RemoteAddr = "127.0.0.1:50007"
	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Header().Get("Content-Type"), "text/event-stream") ||
		mRec.Header().Get("X-Accel-Buffering") != "no" || !strings.Contains(mRec.Body.String(), ": connected") {
		t.Fatalf("unexpected metrics SSE response: %d headers=%v body=%q", mRec.Code, mRec.Header(), mRec.Body.String())
	}

	// 8. POST /logout rejects missing CSRF token and succeeds with valid form-encoded csrf_token.
	badLogout := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader("csrf_token=invalid"))
	badLogout.RemoteAddr = "127.0.0.1:50008"
	badLogout.AddCookie(csrfCookie)
	badLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badLogout.Header.Set("Origin", "http://127.0.0.1:8000")
	badLogoutRec := httptest.NewRecorder()
	h.ServeHTTP(badLogoutRec, badLogout)
	if badLogoutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid logout CSRF, got %d", badLogoutRec.Code)
	}

	form := url.Values{"csrf_token": {csrfCookie.Value}}.Encode()
	okLogout := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form))
	okLogout.RemoteAddr = "127.0.0.1:50008"
	okLogout.AddCookie(csrfCookie)
	okLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okLogout.Header.Set("Origin", "http://127.0.0.1:8000")
	okLogoutRec := httptest.NewRecorder()
	h.ServeHTTP(okLogoutRec, okLogout)
	if okLogoutRec.Code != http.StatusSeeOther || okLogoutRec.Header().Get("Location") != "/login?logged_out=1" {
		t.Fatalf("unexpected logout response: %d loc=%q", okLogoutRec.Code, okLogoutRec.Header().Get("Location"))
	}
}

func TestTablerStaticVendoringAndStrictCSP(t *testing.T) {
	artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"service":      "artifact",
			"version":      "0.2.0",
			"capabilities": []string{"users", "settings", "artifacts"},
		})
	}))
	defer artSrv.Close()

	pfx := netip.MustParsePrefix("127.0.0.0/8")
	devCfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		ServiceTokens:    map[string]string{"artifact": "tok-artifact-secret"},
		StaticServices:   map[string]string{"artifact": artSrv.URL},
	}

	devStore := store.NewMemoryStore()
	devAuth, err := auth.NewAuthenticator(context.Background(), devCfg, devStore, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	devSrv, err := New(devCfg, devStore, devAuth, nil, nil, clients.NewServiceClient(devCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := devSrv.Handler()

	// 1. Vendored static assets are served with expected headers and non-empty payloads; directories return 404.
	staticFiles := []struct {
		path       string
		wantCTPref string
	}{
		{"/static/vendor/tabler.min.css", "text/css"},
		{"/static/vendor/tabler.min.js", "text/javascript"},
		{"/static/vendor/chart.umd.min.js", "text/javascript"},
		{"/static/vendor/LICENSES.txt", "text/plain"},
		{"/static/admin.css", "text/css"},
		{"/static/admin.js", "text/javascript"},
	}
	if len(devSrv.assetVersion) != 12 {
		t.Fatalf("expected 12-char assetVersion, got %q", devSrv.assetVersion)
	}
	fetchedAssets := make(map[string]string, len(staticFiles))
	for _, sf := range staticFiles {
		// Without ?v or with stale ?v: must serve Cache-Control: no-cache
		for _, reqPath := range []string{sf.path, sf.path + "?v=stale0000000"} {
			req := httptest.NewRequest(http.MethodGet, reqPath, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
				t.Fatalf("GET %s failed: status=%d len=%d", reqPath, rec.Code, rec.Body.Len())
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
				t.Fatalf("GET %s expected Cache-Control=no-cache, got %q", reqPath, cc)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, sf.wantCTPref) && !(sf.wantCTPref == "text/javascript" && strings.Contains(ct, "javascript")) {
				t.Fatalf("GET %s unexpected Content-Type %q", reqPath, ct)
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("GET %s missing nosniff header", reqPath)
			}
			if reqPath == sf.path {
				fetchedAssets[sf.path] = rec.Body.String()
			}
		}

		// With matching ?v=<assetVersion>: must serve immutable long-lived Cache-Control
		vPath := sf.path + "?v=" + devSrv.assetVersion
		vReq := httptest.NewRequest(http.MethodGet, vPath, nil)
		vRec := httptest.NewRecorder()
		h.ServeHTTP(vRec, vReq)
		if vRec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", vPath, vRec.Code)
		}
		if cc := vRec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
			t.Fatalf("GET %s expected immutable Cache-Control, got %q", vPath, cc)
		}
	}
	for _, dirPath := range []string{"/static/", "/static/vendor/"} {
		req := httptest.NewRequest(http.MethodGet, dirPath, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for static directory %s, got %d", dirPath, rec.Code)
		}
	}

	// 2. Vendored & custom CSS contain zero external network URLs, @import, @font-face, or sourceMappingURL;
	//    admin.css stays minimal and free of legacy custom widget overrides.
	externalCSSRef := regexp.MustCompile(`(?i)(@import|@font-face|url\(\s*["']?(?:https?:)?//|sourceMappingURL)`)
	for _, cssPath := range []string{"/static/vendor/tabler.min.css", "/static/admin.css"} {
		if m := externalCSSRef.FindString(fetchedAssets[cssPath]); m != "" {
			t.Fatalf("%s contains forbidden external or map reference: %q", cssPath, m)
		}
	}
	adminCSS := fetchedAssets["/static/admin.css"]
	if lines := len(strings.Split(strings.TrimSpace(adminCSS), "\n")); lines > 280 {
		t.Fatalf("admin.css exceeded minimal 280-line budget: got %d lines", lines)
	}
	for _, legacy := range []string{".grid-cards", ".panel", ".pill", ".admin-modal", ".admin-backdrop"} {
		if strings.Contains(adminCSS, legacy) {
			t.Fatalf("admin.css contains legacy custom class %q", legacy)
		}
	}
	if !strings.Contains(fetchedAssets["/static/vendor/LICENSES.txt"], "@tabler/core") ||
		!strings.Contains(fetchedAssets["/static/vendor/LICENSES.txt"], "chart.js") ||
		!strings.Contains(fetchedAssets["/static/vendor/LICENSES.txt"], "MIT License") {
		t.Fatalf("LICENSES.txt missing expected library or MIT License text")
	}

	// 3. Vendored JS and admin.js are strictly CSP-clean and free of dangerous sinks.
	styleElemPattern := regexp.MustCompile(`createElement\s*\(\s*["']style["']`)
	evalPattern := regexp.MustCompile(`\beval\s*\(`)
	newFuncPattern := regexp.MustCompile(`new\s+Function\s*\(`)
	for _, jsPath := range []string{"/static/vendor/tabler.min.js", "/static/vendor/chart.umd.min.js", "/static/admin.js"} {
		body := fetchedAssets[jsPath]
		if strings.Contains(body, "sourceMappingURL") {
			t.Fatalf("%s contains sourceMappingURL", jsPath)
		}
		if evalPattern.MatchString(body) || newFuncPattern.MatchString(body) {
			t.Fatalf("%s contains eval or new Function", jsPath)
		}
		if styleElemPattern.MatchString(body) || strings.Contains(body, "insertAdjacentHTML") || strings.Contains(body, "document.write") {
			t.Fatalf("%s contains style injection or document.write/insertAdjacentHTML", jsPath)
		}
	}
	chartJS := fetchedAssets["/static/vendor/chart.umd.min.js"]
	for _, forbidden := range []string{"innerHTML", "outerHTML", `setAttribute("style"`, `setAttribute('style'`} {
		if strings.Contains(chartJS, forbidden) {
			t.Fatalf("chart.umd.min.js contains forbidden DOM sink %q", forbidden)
		}
	}
	jsBody := fetchedAssets["/static/admin.js"]
	for _, forbidden := range []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"setAttribute(\"style\"",
		"setAttribute('style'",
		"eval(",
		"new Function(",
		".grid-cards",
		"admin-modal",
		"admin-backdrop",
	} {
		if strings.Contains(jsBody, forbidden) {
			t.Fatalf("admin.js contains forbidden pattern %q", forbidden)
		}
	}
	for _, required := range []string{
		"AbortController",
		"WeakMap",
		"safeViewerURL",
		"pageshow",
		"packClassifyBatches",
		"CLASSIFY_MAX_BYTES",
		"tailClassifyPending",
		"autoTailScanRunning",
		"tailReconnecting",
		"clearTailReconnectTimer",
		"resetTailDedup",
		"buildFansCard",
		"buildPowerClocksCard",
		"buildNetworkCard",
		"isValidTimestamp",
		"hw-details-row",
		"renderStatsTab",
		"cleanupStatsTab",
		"buildStatsContent",
	} {
		if !strings.Contains(jsBody, required) {
			t.Fatalf("admin.js missing required safety/lifecycle pattern %q", required)
		}
	}
	// Ensure zero non-Tabler Tailwind min-w-0 class regressions or inline event handlers in admin.js
	if strings.Contains(jsBody, "min-w-0") {
		t.Fatalf("admin.js contains non-Tabler class min-w-0")
	}
	jsInlineHandler := regexp.MustCompile(`setAttribute\s*\(\s*["']on[a-z]+["']`)
	if m := jsInlineHandler.FindString(jsBody); m != "" {
		t.Fatalf("admin.js contains forbidden inline event handler attribute %q", m)
	}

	// 4. SSR app pages render with Tabler CSS+JS, Chart.js (overview), ?v=<hash>, strict CSP, zero modal-backdrop,
	//    zero inline style=/on*=/scripts, and zero external refs.
	inlineStyleAttr := regexp.MustCompile(`(?i)\sstyle\s*=`)
	inlineEventAttr := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	inlineStyleTag := regexp.MustCompile(`(?i)<style[\s>]`)
	externalHTMLRef := regexp.MustCompile(`(?i)<(?:link|script)\b[^>]*\b(?:href|src)\s*=\s*["']?\s*(?:https?:)?//`)
	scriptTagPattern := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)

	assertPageSecure := func(t *testing.T, handler http.Handler, path, assetVer string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:50100"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, rec.Code, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != adminCSP {
			t.Fatalf("GET %s unexpected CSP %q (want %q)", path, csp, adminCSP)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`href="/static/vendor/tabler.min.css?v=` + assetVer + `"`,
			`href="/static/admin.css?v=` + assetVer + `"`,
			`src="/static/vendor/tabler.min.js?v=` + assetVer + `"`,
			`src="/static/admin.js?v=` + assetVer + `"`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("GET %s missing %s", path, want)
			}
		}
		for _, forbiddenHTML := range []string{"modal-backdrop", "admin-modal", "admin-backdrop", "grid-cards"} {
			if strings.Contains(body, forbiddenHTML) {
				t.Fatalf("GET %s contains forbidden legacy/backdrop markup %q", path, forbiddenHTML)
			}
		}
		if m := inlineStyleAttr.FindString(body); m != "" {
			t.Fatalf("GET %s contains inline style attribute %q", path, m)
		}
		if m := inlineEventAttr.FindString(body); m != "" {
			t.Fatalf("GET %s contains inline event attribute %q", path, m)
		}
		if inlineStyleTag.MatchString(body) {
			t.Fatalf("GET %s contains inline <style> tag", path)
		}
		if m := externalHTMLRef.FindString(body); m != "" {
			t.Fatalf("GET %s contains external <link>/<script> reference %q", path, m)
		}
		for _, sm := range scriptTagPattern.FindAllStringSubmatch(body, -1) {
			attrs, inner := sm[1], strings.TrimSpace(sm[2])
			if !strings.Contains(attrs, `src="/static/`) || inner != "" {
				t.Fatalf("GET %s contains disallowed/inline <script attrs=%q inner=%q>", path, attrs, inner)
			}
		}
		return body
	}

	ovBody := assertPageSecure(t, h, "/", devSrv.assetVersion)
	if !strings.Contains(ovBody, `src="/static/vendor/chart.umd.min.js?v=`+devSrv.assetVersion+`"`) {
		t.Fatalf("GET / missing versioned chart.umd.min.js script tag")
	}
	if !strings.Contains(ovBody, `id="hw-details-row"`) {
		t.Fatalf("GET / missing hw-details-row container")
	}
	for _, p := range []string{"/", "/access", "/logs", "/audit", "/services/artifact"} {
		body := assertPageSecure(t, h, p, devSrv.assetVersion)
		for _, marker := range []string{
			"data-theme-toggle",
			`data-bs-toggle="collapse" data-bs-target="#sidebar-menu"`,
			`id="confirm-modal"`,
			`id="secret-modal"`,
			`id="nav-access"`,
			`id="toast"`,
			`name="csrf_token"`,
			"align-items-center d-lg-none",
		} {
			if !strings.Contains(body, marker) {
				t.Fatalf("GET %s missing expected UI element %q", p, marker)
			}
		}
	}
	if accessBody := assertPageSecure(t, h, "/access", devSrv.assetVersion); !strings.Contains(accessBody, `id="access"`) ||
		!strings.Contains(accessBody, `id="access-kpi-grid"`) ||
		!strings.Contains(accessBody, `id="access-tabs"`) ||
		!strings.Contains(accessBody, `id="access-service-filter"`) ||
		!strings.Contains(accessBody, `id="secret-modal-input"`) {
		t.Fatalf("GET /access missing expected Users & Access hub UI elements")
	}
	if logsBody := assertPageSecure(t, h, "/logs", devSrv.assetVersion); !strings.Contains(logsBody, `role="switch"`) ||
		!strings.Contains(logsBody, `id="log-scan-rules-btn"`) ||
		!strings.Contains(logsBody, `id="log-scan-amber-btn"`) ||
		!strings.Contains(logsBody, `id="log-scan-both-btn"`) ||
		!strings.Contains(logsBody, `id="log-auto-rules"`) ||
		!strings.Contains(logsBody, `id="log-class-filter"`) ||
		!strings.Contains(logsBody, `id="log-detail-modal"`) {
		t.Fatalf("GET /logs missing expected classification UI controls")
	}
	if auditBody := assertPageSecure(t, h, "/audit", devSrv.assetVersion); !strings.Contains(auditBody, `id="audit-older-btn"`) ||
		!strings.Contains(auditBody, `id="audit-footer"`) {
		t.Fatalf("GET /audit missing pagination footer/button")
	}
	if svcUpperBody := assertPageSecure(t, h, "/services/Artifact", devSrv.assetVersion); !strings.Contains(svcUpperBody, `class="nav-item active" data-nav-service="artifact"`) ||
		!strings.Contains(svcUpperBody, `role="tabpanel"`) {
		t.Fatalf("GET /services/Artifact did not normalize active sidebar state or tabpanel role")
	}

	// Unconfigured ops-agent cleanly returns 503 on metrics SSE endpoint.
	unconfStreamReq := httptest.NewRequest(http.MethodGet, "/api/stream/metrics", nil)
	unconfStreamReq.RemoteAddr = "127.0.0.1:50101"
	unconfStreamRec := httptest.NewRecorder()
	h.ServeHTTP(unconfStreamRec, unconfStreamReq)
	if unconfStreamRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ops-agent unconfigured, got %d", unconfStreamRec.Code)
	}

	// 5. Login page in Google auth mode and Cloudflare-only mode both use Tabler + strict CSP + cache busting.
	googleCfg := config.Config{
		PublicBaseURL:      "https://admin.cubus.sh",
		PublicIsHTTPS:      true,
		AuthMode:           config.AuthModeGoogle,
		AllowedEmails:      map[string]struct{}{"owner@cubus.sh": {}},
		GoogleClientID:     "client-id",
		GoogleClientSecret: "client-secret",
	}
	googleStore := store.NewMemoryStore()
	googleAuth, err := auth.NewAuthenticator(context.Background(), googleCfg, googleStore, auth.AuthenticatorOptions{
		GoogleAuthEndpoint:  "https://accounts.google.com/o/oauth2/v2/auth",
		GoogleTokenEndpoint: "https://oauth2.googleapis.com/token",
		GoogleJWKSURLOverride: "https://www.googleapis.com/oauth2/v3/certs",
	})
	if err != nil {
		t.Fatal(err)
	}
	googleSrv, err := New(googleCfg, googleStore, googleAuth, nil, nil, clients.NewServiceClient(googleCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	loginBody := assertPageSecure(t, googleSrv.Handler(), "/login", googleSrv.assetVersion)
	if !strings.Contains(loginBody, "Sign in with Google") || !strings.Contains(loginBody, "data-theme-toggle") {
		t.Fatalf("GET /login missing expected login UI controls")
	}

	cfCfg := config.Config{
		PublicBaseURL:      "https://admin.cubus.sh",
		PublicIsHTTPS:      true,
		AuthMode:           config.AuthModeCloudflare,
		CFAccessTeamDomain: "https://cubus.cloudflareaccess.com",
		CFAccessAUD:        "aud-test",
		AllowedEmails:      map[string]struct{}{"owner@cubus.sh": {}},
	}
	cfStore := store.NewMemoryStore()
	cfAuth, err := auth.NewAuthenticator(context.Background(), cfCfg, cfStore, auth.AuthenticatorOptions{
		CFJWKSURLOverride: "https://cubus.cloudflareaccess.com/cdn-cgi/access/certs",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfSrv, err := New(cfCfg, cfStore, cfAuth, nil, nil, clients.NewServiceClient(cfCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cfLoginBody := assertPageSecure(t, cfSrv.Handler(), "/login", cfSrv.assetVersion)
	if !strings.Contains(cfLoginBody, "Cf-Access-Jwt-Assertion") || strings.Contains(cfLoginBody, "Sign in with Google") ||
		!strings.Contains(cfLoginBody, "https://cubus.cloudflareaccess.com/cdn-cgi/access/logout") {
		t.Fatalf("GET /login in CloudflareOnly mode missing expected content: %s", cfLoginBody)
	}
}

func TestLogClassifyAPIAndAmberFallback(t *testing.T) {
	var choiceFail bool
	var choiceFailNested bool
	var choiceClassifyCalls int
	var lastClassifyInputs int

	choiceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-choice-secret" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "choice",
				"version":      "0.2.0",
				"model":        "amber-150m",
				"capabilities": []string{"settings", "classify"},
				"endpoints": map[string]string{
					"classify": "POST /admin/v1/classify",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/classify":
			if choiceFail {
				w.WriteHeader(http.StatusServiceUnavailable)
				if choiceFailNested {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]string{
							"message": "GPU worker warming up (nested)",
							"type":    "server_error",
						},
					})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "GPU worker warming up"})
				}
				return
			}
			choiceClassifyCalls++
			var req struct {
				Model  string            `json:"model"`
				Input  []string          `json:"input"`
				Labels map[string]string `json:"labels"`
				Prompt string            `json:"prompt"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			if req.Model != "amber-150m" || len(req.Input) == 0 || len(req.Labels) != 4 || req.Prompt == "" {
				http.Error(w, `{"error":"invalid classify contract"}`, http.StatusBadRequest)
				return
			}
			lastClassifyInputs = len(req.Input)
			data := make([]map[string]any, 0, len(req.Input))
			for idx, text := range req.Input {
				if strings.Contains(text, "SIMULATE_ITEM_ERROR") {
					data = append(data, map[string]any{
						"object": "classification",
						"index":  idx,
						"error":  "single item inference timeout",
					})
					continue
				}
				prediction := "normal"
				score := 0.90
				preds := []map[string]any{
					{"label": "normal", "score": 0.90},
					{"label": "operational_error", "score": 0.05},
					{"label": "suspicious_recon", "score": 0.03},
					{"label": "malicious_attack", "score": 0.02},
				}
				if strings.Contains(text, "UNION") || strings.Contains(text, "sqlmap") {
					prediction = "malicious_attack"
					score = 0.85
					preds = []map[string]any{
						{"label": "malicious_attack", "score": 0.85},
						{"label": "suspicious_recon", "score": 0.12},
						{"label": "operational_error", "score": 0.02},
						{"label": "normal", "score": 0.01},
					}
				} else if strings.Contains(text, ".env") {
					prediction = "suspicious_recon"
					score = 0.80
					preds = []map[string]any{
						{"label": "suspicious_recon", "score": 0.80},
						{"label": "malicious_attack", "score": 0.10},
						{"label": "normal", "score": 0.05},
						{"label": "operational_error", "score": 0.05},
					}
				}
				data = append(data, map[string]any{
					"object":      "classification",
					"index":       idx,
					"prediction":  prediction,
					"score":       score,
					"predictions": preds,
				})
			}
			tokens := len(req.Input) * 25
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"model":  "amber-150m",
				"data":   data,
				"usage": map[string]int{
					"prompt_tokens": tokens,
					"total_tokens":  tokens,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer choiceSrv.Close()

	pfx := netip.MustParsePrefix("127.0.0.0/8")
	cfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		ServiceTokens:    map[string]string{"choice": "tok-choice-secret"},
		StaticServices:   map[string]string{"choice": choiceSrv.URL},
	}

	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), cfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svcCli := clients.NewServiceClient(cfg, nil)
	srv, err := New(cfg, st, authenticator, nil, nil, svcCli, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Obtain CSRF cookie from /logs
	logsReq := httptest.NewRequest(http.MethodGet, "/logs", nil)
	logsReq.RemoteAddr = "127.0.0.1:50200"
	logsRec := httptest.NewRecorder()
	h.ServeHTTP(logsRec, logsReq)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /logs failed: %d", logsRec.Code)
	}
	csrfCookie := logsRec.Result().Cookies()[0]

	// 1. GET /api/logs/classifier-info reports CRS + Sigma + reachable Amber-150M.
	infoReq := httptest.NewRequest(http.MethodGet, "/api/logs/classifier-info", nil)
	infoReq.RemoteAddr = "127.0.0.1:50201"
	infoRec := httptest.NewRecorder()
	h.ServeHTTP(infoRec, infoReq)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs/classifier-info failed: %d %s", infoRec.Code, infoRec.Body.String())
	}
	var infoResp struct {
		RuleEngine struct {
			CorazaVersion string `json:"coraza_version"`
			CRSVersion    string `json:"crs_version"`
			SigmaRules    int    `json:"sigma_rules"`
		} `json:"rule_engine"`
		Amber struct {
			Available bool   `json:"available"`
			Service   string `json:"service"`
			Model     string `json:"model"`
		} `json:"amber"`
	}
	if err := json.Unmarshal(infoRec.Body.Bytes(), &infoResp); err != nil {
		t.Fatal(err)
	}
	if !infoResp.Amber.Available || infoResp.Amber.Service != "choice" || infoResp.Amber.Model != "amber-150m" || infoResp.RuleEngine.SigmaRules < 9 {
		t.Fatalf("unexpected classifier-info: %+v", infoResp)
	}

	postClassify := func(body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:50202"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:8000")
		if withCSRF {
			req.AddCookie(csrfCookie)
			req.Header.Set("X-CSRF-Token", csrfCookie.Value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. Auth, CSRF enforcement, and input validation.
	unauthInfo := httptest.NewRequest(http.MethodGet, "/api/logs/classifier-info", nil)
	unauthInfo.RemoteAddr = "203.0.113.5:50201"
	unauthInfoRec := httptest.NewRecorder()
	h.ServeHTTP(unauthInfoRec, unauthInfo)
	if unauthInfoRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback classifier-info, got %d", unauthInfoRec.Code)
	}

	unauthClassify := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(`{"mode":"rules","entries":[{"service":"admin","message":"ok"}]}`))
	unauthClassify.RemoteAddr = "203.0.113.5:50202"
	unauthClassify.AddCookie(csrfCookie)
	unauthClassify.Header.Set("X-CSRF-Token", csrfCookie.Value)
	unauthClassify.Header.Set("Origin", "http://127.0.0.1:8000")
	unauthClassifyRec := httptest.NewRecorder()
	h.ServeHTTP(unauthClassifyRec, unauthClassify)
	if unauthClassifyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback classify, got %d", unauthClassifyRec.Code)
	}

	xSiteClassify := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(`{"mode":"rules","entries":[{"service":"admin","message":"ok"}]}`))
	xSiteClassify.RemoteAddr = "127.0.0.1:50202"
	xSiteClassify.AddCookie(csrfCookie)
	xSiteClassify.Header.Set("X-CSRF-Token", csrfCookie.Value)
	xSiteClassify.Header.Set("Origin", "https://evil.example")
	xSiteClassify.Header.Set("Sec-Fetch-Site", "cross-site")
	xSiteClassifyRec := httptest.NewRecorder()
	h.ServeHTTP(xSiteClassifyRec, xSiteClassify)
	if xSiteClassifyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site classify, got %d", xSiteClassifyRec.Code)
	}

	formBypassClassify := httptest.NewRequest(http.MethodPost, "/api/logs/classify", strings.NewReader("csrf_token="+url.QueryEscape(csrfCookie.Value)))
	formBypassClassify.RemoteAddr = "127.0.0.1:50202"
	formBypassClassify.AddCookie(csrfCookie)
	formBypassClassify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formBypassClassify.Header.Set("Origin", "http://127.0.0.1:8000")
	formBypassClassifyRec := httptest.NewRecorder()
	h.ServeHTTP(formBypassClassifyRec, formBypassClassify)
	if formBypassClassifyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when classify omits X-CSRF-Token header, got %d", formBypassClassifyRec.Code)
	}

	if rec := postClassify(`{"mode":"rules","entries":[{"service":"admin","message":"ok"}]}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", rec.Code)
	}
	if rec := postClassify(`{"mode":"rules"`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %d", rec.Code)
	}
	if rec := postClassify(`{"mode":"invalid","entries":[{"service":"admin","message":"ok"}]}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rec.Code)
	}
	if rec := postClassify(`{"mode":"rules","entries":[]}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty entries, got %d", rec.Code)
	}

	tooMany := make([]map[string]any, 201)
	for i := range tooMany {
		tooMany[i] = map[string]any{"service": "admin", "message": "ok"}
	}
	tooManyRaw, _ := json.Marshal(map[string]any{"mode": "rules", "entries": tooMany})
	if rec := postClassify(string(tooManyRaw), true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >200 entries, got %d", rec.Code)
	}

	oversized := `{"mode":"rules","entries":[{"service":"admin","message":"` + strings.Repeat("A", (512<<10)+1024) + `"}]}`
	if rec := postClassify(oversized, true); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >512KiB body, got %d", rec.Code)
	}

	// 3. mode=rules detects SQLi and clean entries.
	rulesPayload := `{
		"mode":"rules",
		"entries":[
			{"ts":"2026-11-26T00:00:00Z","service":"nginx-proxy","level":"info","message":"200 cubus.sh GET / HTTP/2","structured":{"host":"cubus.sh","status":200,"request":"GET / HTTP/2","client_ip":"203.0.113.10","user_agent":"Mozilla/5.0"}},
			{"ts":"2026-11-26T00:00:01Z","service":"nginx-proxy","level":"warn","message":"400 cubus.sh GET /?id=1%20UNION%20SELECT%201,2 HTTP/2","structured":{"host":"cubus.sh","status":400,"request":"GET /?id=1%20UNION%20SELECT%201,2 HTTP/2","client_ip":"198.51.100.5","user_agent":"Mozilla/5.0"}}
		]
	}`
	rec := postClassify(rulesPayload, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("mode=rules failed: %d %s", rec.Code, rec.Body.String())
	}
	var rulesResp struct {
		Summary struct {
			Total       int `json:"total"`
			RuleFlagged int `json:"rule_flagged"`
		} `json:"summary"`
		Results []struct {
			Rule struct {
				Verdict  string `json:"verdict"`
				Category string `json:"category"`
			} `json:"rule"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rulesResp); err != nil {
		t.Fatal(err)
	}
	if rulesResp.Summary.Total != 2 || rulesResp.Summary.RuleFlagged != 1 ||
		rulesResp.Results[0].Rule.Verdict != "clean" || rulesResp.Results[1].Rule.Category != "sqli" {
		t.Fatalf("unexpected mode=rules response: %+v", rulesResp)
	}

	// 4. mode=amber classifies via choice Admin API (including usage & per-item error propagation).
	amberRec := postClassify(`{"mode":"amber","entries":[{"service":"nginx-proxy","message":"404 /.env","structured":{"status":404,"request":"GET /.env HTTP/2"}},{"service":"admin","message":"SIMULATE_ITEM_ERROR"}]}`, true)
	if amberRec.Code != http.StatusOK || choiceClassifyCalls != 1 {
		t.Fatalf("mode=amber failed: %d %s", amberRec.Code, amberRec.Body.String())
	}
	var amberResp struct {
		AmberEvaluated int `json:"amber_evaluated"`
		AmberUsage     *struct {
			PromptTokens int `json:"prompt_tokens"`
			TotalTokens  int `json:"total_tokens"`
		} `json:"amber_usage"`
		Results []struct {
			Amber *struct {
				Evaluated     bool               `json:"evaluated"`
				Choice        string             `json:"choice"`
				Confidence    float64            `json:"confidence"`
				Probabilities map[string]float64 `json:"probabilities"`
				Error         string             `json:"error"`
			} `json:"amber"`
		} `json:"results"`
	}
	if err := json.Unmarshal(amberRec.Body.Bytes(), &amberResp); err != nil {
		t.Fatal(err)
	}
	if amberResp.AmberEvaluated != 1 || amberResp.AmberUsage == nil || amberResp.AmberUsage.TotalTokens != 50 {
		t.Fatalf("unexpected mode=amber metadata: evaluated=%d usage=%+v", amberResp.AmberEvaluated, amberResp.AmberUsage)
	}
	if len(amberResp.Results) != 2 || amberResp.Results[0].Amber == nil || amberResp.Results[0].Amber.Choice != "suspicious_recon" || amberResp.Results[0].Amber.Confidence != 0.80 || amberResp.Results[0].Amber.Probabilities["suspicious_recon"] != 0.80 {
		t.Fatalf("unexpected mode=amber item 0: %+v", amberResp.Results[0].Amber)
	}
	if amberResp.Results[1].Amber == nil || amberResp.Results[1].Amber.Evaluated || amberResp.Results[1].Amber.Error != "single item inference timeout" {
		t.Fatalf("unexpected mode=amber item 1 error: %+v", amberResp.Results[1].Amber)
	}

	// 5. mode=both on 60 entries caps Amber at 50 and prioritizes rule-flagged entries.
	sixty := make([]map[string]any, 60)
	for i := range sixty {
		sixty[i] = map[string]any{
			"ts":      "2026-11-26T00:00:00Z",
			"service": "nginx-proxy",
			"level":   "info",
			"message": "200 cubus.sh GET / HTTP/2",
			"structured": map[string]any{
				"host": "cubus.sh", "status": 200, "request": "GET / HTTP/2", "user_agent": "Mozilla/5.0",
			},
		}
	}
	sixty[3] = map[string]any{
		"ts":      "2026-11-26T00:00:01Z",
		"service": "nginx-proxy",
		"level":   "warn",
		"message": "404 cubus.sh GET /.env HTTP/2",
		"structured": map[string]any{
			"host": "cubus.sh", "status": 404, "request": "GET /.env HTTP/2", "user_agent": "sqlmap/1.8",
		},
	}
	sixtyRaw, _ := json.Marshal(map[string]any{"mode": "both", "entries": sixty})
	bothRec := postClassify(string(sixtyRaw), true)
	if bothRec.Code != http.StatusOK || lastClassifyInputs != 50 {
		t.Fatalf("mode=both failed: code=%d lastClassifyInputs=%d body=%s", bothRec.Code, lastClassifyInputs, bothRec.Body.String())
	}
	var bothResp struct {
		AmberEvaluated int `json:"amber_evaluated"`
		Results        []struct {
			Rule  any `json:"rule"`
			Amber *struct {
				Evaluated bool   `json:"evaluated"`
				Choice    string `json:"choice"`
			} `json:"amber"`
		} `json:"results"`
	}
	if err := json.Unmarshal(bothRec.Body.Bytes(), &bothResp); err != nil {
		t.Fatal(err)
	}
	if bothResp.AmberEvaluated != 50 || len(bothResp.Results) != 60 || bothResp.Results[3].Amber == nil || bothResp.Results[3].Amber.Choice != "malicious_attack" {
		t.Fatalf("unexpected mode=both response: evaluated=%d len=%d item3=%+v", bothResp.AmberEvaluated, len(bothResp.Results), bothResp.Results[3])
	}
	if bothResp.Results[59].Amber == nil || bothResp.Results[59].Amber.Evaluated {
		t.Fatalf("expected non-nil Amber{Evaluated:false} for unselected entry, got %+v", bothResp.Results[59].Amber)
	}

	// 6. Upstream choice failure: mode=amber returns 502; mode=both returns 200 with rules + amber_error (flat & nested error shapes).
	choiceFail = true
	if failAmber := postClassify(`{"mode":"amber","entries":[{"service":"admin","message":"ok"}]}`, true); failAmber.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on choice upstream failure in mode=amber, got %d", failAmber.Code)
	}
	bothRulesPayload := strings.Replace(rulesPayload, `"mode":"rules"`, `"mode":"both"`, 1)
	bothFallback := postClassify(bothRulesPayload, true)
	if bothFallback.Code != http.StatusOK || !strings.Contains(bothFallback.Body.String(), "GPU worker warming up") ||
		!strings.Contains(bothFallback.Body.String(), `"category":"sqli"`) {
		t.Fatalf("expected 200 with rules + amber_error in mode=both, got %d %s", bothFallback.Code, bothFallback.Body.String())
	}
	choiceFailNested = true
	bothFallbackNested := postClassify(bothRulesPayload, true)
	if bothFallbackNested.Code != http.StatusOK || !strings.Contains(bothFallbackNested.Body.String(), "GPU worker warming up (nested)") {
		t.Fatalf("expected nested OpenAI-style error extraction in mode=both, got %d %s", bothFallbackNested.Code, bothFallbackNested.Body.String())
	}
	choiceFailNested = false
	choiceFail = false

	// Verify extractUpstreamError sanitizes control chars and bounds oversized messages.
	oversizedFlat, _ := json.Marshal(map[string]string{"error": "bad\n\x00" + strings.Repeat("Z", maxUpstreamErrorRunes+80)})
	gotErr := extractUpstreamError(oversizedFlat, http.StatusBadGateway, nil)
	if strings.ContainsAny(gotErr, "\r\n\x00") || len([]rune(gotErr)) > maxUpstreamErrorRunes || !strings.HasSuffix(gotErr, "...") {
		t.Fatalf("expected sanitized bounded upstream error <= %d runes, got %d %q", maxUpstreamErrorRunes, len([]rune(gotErr)), gotErr)
	}

	// 7. Unconfigured / unavailable classifier service returns 503 for mode=amber and 200+amber_error for mode=both.
	noChoiceCfg := cfg
	noChoiceCfg.StaticServices = nil
	noChoiceCfg.ServiceTokens = nil
	noChoiceSrv, err := New(noChoiceCfg, st, authenticator, nil, nil, clients.NewServiceClient(noChoiceCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	noChoiceReq := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(`{"mode":"amber","entries":[{"service":"admin","message":"ok"}]}`))
	noChoiceReq.RemoteAddr = "127.0.0.1:50203"
	noChoiceReq.AddCookie(csrfCookie)
	noChoiceReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	noChoiceReq.Header.Set("Origin", "http://127.0.0.1:8000")
	noChoiceReq.Header.Set("Content-Type", "application/json")
	noChoiceRec := httptest.NewRecorder()
	noChoiceSrv.Handler().ServeHTTP(noChoiceRec, noChoiceReq)
	if noChoiceRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when classifier unavailable, got %d %s", noChoiceRec.Code, noChoiceRec.Body.String())
	}

	noChoiceBothReq := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(bothRulesPayload))
	noChoiceBothReq.RemoteAddr = "127.0.0.1:50204"
	noChoiceBothReq.AddCookie(csrfCookie)
	noChoiceBothReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	noChoiceBothReq.Header.Set("Origin", "http://127.0.0.1:8000")
	noChoiceBothReq.Header.Set("Content-Type", "application/json")
	noChoiceBothRec := httptest.NewRecorder()
	noChoiceSrv.Handler().ServeHTTP(noChoiceBothRec, noChoiceBothReq)
	if noChoiceBothRec.Code != http.StatusOK || !strings.Contains(noChoiceBothRec.Body.String(), `"category":"sqli"`) || !strings.Contains(noChoiceBothRec.Body.String(), `"amber_error":"no reachable service`) {
		t.Fatalf("expected 200 with rules + amber_error when classifier unavailable in mode=both, got %d %s", noChoiceBothRec.Code, noChoiceBothRec.Body.String())
	}

	// 8. Service without "classify" capability is not treated as an Amber classifier; bogus/empty choice results trigger 502 / amber_error.
	noCapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "choice",
				"version":      "0.1.0",
				"capabilities": []string{"settings"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer noCapSrv.Close()

	noCapCfg := cfg
	noCapCfg.StaticServices = map[string]string{"choice": noCapSrv.URL}
	noCapWeb, err := New(noCapCfg, st, authenticator, nil, nil, clients.NewServiceClient(noCapCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	noCapInfoReq := httptest.NewRequest(http.MethodGet, "/api/logs/classifier-info", nil)
	noCapInfoReq.RemoteAddr = "127.0.0.1:50205"
	noCapInfoRec := httptest.NewRecorder()
	noCapWeb.Handler().ServeHTTP(noCapInfoRec, noCapInfoReq)
	if noCapInfoRec.Code != http.StatusOK || !strings.Contains(noCapInfoRec.Body.String(), `"available":false`) {
		t.Fatalf("expected available=false when choice lacks classify capability, got %d %s", noCapInfoRec.Code, noCapInfoRec.Body.String())
	}

	bogusResultsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service": "choice", "model": "amber-150m", "capabilities": []string{"classify"},
				"endpoints": map[string]string{"classify": "POST /admin/v1/classify"},
			})
		case "/admin/v1/classify":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "model": "amber-150m", "data": []any{}})
		}
	}))
	defer bogusResultsSrv.Close()

	bogusCfg := cfg
	bogusCfg.StaticServices = map[string]string{"choice": bogusResultsSrv.URL}
	bogusWeb, err := New(bogusCfg, st, authenticator, nil, nil, clients.NewServiceClient(bogusCfg, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	bogusReq := httptest.NewRequest(http.MethodPost, "/api/logs/classify", bytes.NewBufferString(`{"mode":"amber","entries":[{"service":"admin","message":"ok"}]}`))
	bogusReq.RemoteAddr = "127.0.0.1:50206"
	bogusReq.AddCookie(csrfCookie)
	bogusReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	bogusReq.Header.Set("Origin", "http://127.0.0.1:8000")
	bogusReq.Header.Set("Content-Type", "application/json")
	bogusRec := httptest.NewRecorder()
	bogusWeb.Handler().ServeHTTP(bogusRec, bogusReq)
	if bogusRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on empty amber results, got %d %s", bogusRec.Code, bogusRec.Body.String())
	}

	// 9. Concurrency semaphore saturation returns 503 + Retry-After.
	for i := 0; i < cap(srv.classifySem); i++ {
		srv.classifySem <- struct{}{}
	}
	satRec := postClassify(`{"mode":"rules","entries":[{"service":"admin","message":"ok"}]}`, true)
	for i := 0; i < cap(srv.classifySem); i++ {
		<-srv.classifySem
	}
	if satRec.Code != http.StatusServiceUnavailable || satRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 503 with Retry-After when classifySem is saturated, got %d headers=%v", satRec.Code, satRec.Header())
	}
}

func TestSSESessionRevocationClosesStreamsOnHeartbeat(t *testing.T) {
	// Mock ops-agent that streams metrics and holds a live log stream open until client disconnects.
	opsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ops/v1/system":
			_ = json.NewEncoder(w).Encode(map[string]any{"cpu": map[string]any{"usage_pct": 10.0}, "history": []any{}})
		case "/ops/v1/containers":
			_ = json.NewEncoder(w).Encode(map[string]any{"containers": []any{}})
		case "/ops/v1/logs/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: {\"service\":\"artifact\",\"message\":\"hello\"}\n\n"))
			if fl != nil {
				fl.Flush()
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer opsSrv.Close()

	cfg := config.Config{
		PublicBaseURL:      "http://127.0.0.1:8000",
		PublicIsLoopback:   true,
		AuthMode:           config.AuthModeGoogle,
		AllowedEmails:      map[string]struct{}{"owner@cubus.sh": {}},
		GoogleClientID:     "client-id",
		GoogleClientSecret: "client-secret",
		OpsAgentURL:        opsSrv.URL,
	}
	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), cfg, st, auth.AuthenticatorOptions{
		GoogleAuthEndpoint:    "https://accounts.google.com/o/oauth2/v2/auth",
		GoogleTokenEndpoint:   "https://oauth2.googleapis.com/token",
		GoogleJWKSURLOverride: "https://www.googleapis.com/oauth2/v3/certs",
	})
	if err != nil {
		t.Fatal(err)
	}
	opsCli := clients.NewOpsClient(cfg.OpsAgentURL, "")
	srv, err := New(cfg, st, authenticator, opsCli, nil, clients.NewServiceClient(cfg, opsCli), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv.sseHeartbeatOverride = 20 * time.Millisecond
	h := srv.Handler()

	for _, path := range []string{"/api/stream/metrics", "/api/logs/stream?service=artifact"} {
		t.Run(path, func(t *testing.T) {
			cookieRec := httptest.NewRecorder()
			sess, err := authenticator.CreateSession(context.Background(), cookieRec, "owner@cubus.sh", "Owner")
			if err != nil {
				t.Fatal(err)
			}
			var sessCookie *http.Cookie
			for _, c := range cookieRec.Result().Cookies() {
				if c.Name == "admin_session" {
					sessCookie = c
				}
			}
			if sessCookie == nil {
				t.Fatalf("expected admin_session cookie")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
			req.AddCookie(sessCookie)
			rec := httptest.NewRecorder()

			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeHTTP(rec, req)
			}()

			// Revoke session shortly after stream opens; next 20ms heartbeat must close stream promptly.
			time.Sleep(30 * time.Millisecond)
			if err := st.DeleteSession(context.Background(), sess.TokenHash); err != nil {
				t.Fatal(err)
			}

			select {
			case <-done:
			case <-time.After(1 * time.Second):
				t.Fatalf("SSE stream %s did not terminate after session revocation", path)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("expected initial 200 for %s, got %d", path, rec.Code)
			}
		})
	}
}

func TestUsersAndAccessControlPlaneRoutesAuditAndSecurity(t *testing.T) {
	const (
		audownUserID   = "11111111-1111-1111-1111-111111111111"
		audownInviteID = "22222222-2222-2222-2222-222222222222"
		choiceKeyID    = "33333333-3333-3333-3333-333333333333"
		rawInviteTok   = "SUPER_SECRET_INVITE_TOKEN_XYZ987654321"
		rawInviteURL   = "https://audown.cubus.sh/invite/" + rawInviteTok
		rawAPIKey      = "chk_SUPER_SECRET_API_KEY_PLAINTEXT_987654321"
		keyPrefix      = "chk_SUPER_SE"
	)

	var (
		gotInviteCreatedBy string
		gotInviteTTL       *int
		gotKeyCreatedBy    string
		gotKeyExpiresDays  *int
		gotPatchedStatus   string
	)

	// Mock audown :9090 Admin API
	audownSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-audown-secret" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "audown",
				"version":      "0.2.0",
				"capabilities": []string{"settings", "users", "invites"},
				"user_capabilities": map[string]bool{
					"create":         false,
					"approve":        false,
					"toggle_status":  true,
					"reset_password": false,
					"change_role":    false,
					"delete":         true,
					"sessions":       true,
					"invites":        true,
				},
				"user_columns": []map[string]any{
					{"key": "active_sessions", "label": "Sessions"},
					{"key": "last_login_at", "label": "Last Login", "format": "datetime"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []map[string]any{
					{
						"id":              audownUserID,
						"display_name":    "Carol",
						"username":        "Carol",
						"status":          "active",
						"active_sessions": 2,
						"last_login_at":   "2026-11-26T00:00:00Z",
						"created_at":      "2026-11-20T00:00:00Z",
					},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/admin/v1/users/"+audownUserID:
			var body struct {
				Status string `json:"status"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			gotPatchedStatus = body.Status
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           audownUserID,
				"display_name": "Carol",
				"status":       body.Status,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/users/"+audownUserID+"/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": 2, "user_id": audownUserID})
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/users/"+audownUserID:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": audownUserID})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/invites":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"invites": []map[string]any{
					{
						"id":           audownInviteID,
						"display_name": "Eve",
						"status":       "pending",
						"expires_at":   "2026-12-03T00:00:00Z",
						"created_by":   "owner@cubus.sh",
						"created_at":   "2026-11-26T00:00:00Z",
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/invites":
			var body struct {
				DisplayName string `json:"display_name"`
				TTLHours    *int   `json:"ttl_hours"`
				CreatedBy   string `json:"created_by"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid body"}`, http.StatusBadRequest)
				return
			}
			gotInviteCreatedBy = body.CreatedBy
			gotInviteTTL = body.TTLHours
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"invite": map[string]any{
					"id":           audownInviteID,
					"display_name": body.DisplayName,
					"status":       "pending",
					"expires_at":   "2026-12-03T00:00:00Z",
					"created_by":   body.CreatedBy,
					"created_at":   "2026-11-26T00:00:00Z",
				},
				"invite_url": rawInviteURL,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/invites/"+audownInviteID:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": audownInviteID})
		default:
			http.NotFound(w, r)
		}
	}))
	defer audownSrv.Close()

	// Mock choice :9090 Admin API
	choiceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-choice-secret" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "choice",
				"version":      "0.1.0",
				"model":        "amber-150m",
				"capabilities": []string{"settings", "classify", "api_keys"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/api-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_keys": []map[string]any{
					{
						"id":            choiceKeyID,
						"name":          "CI Pipeline",
						"owner":         "platform",
						"key_prefix":    keyPrefix,
						"status":        "active",
						"request_count": 42,
						"created_by":    "owner@cubus.sh",
						"created_at":    "2026-11-26T00:00:00Z",
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/api-keys":
			var body struct {
				Name          string `json:"name"`
				Owner         string `json:"owner"`
				ExpiresInDays *int   `json:"expires_in_days"`
				CreatedBy     string `json:"created_by"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid body"}`, http.StatusBadRequest)
				return
			}
			gotKeyCreatedBy = body.CreatedBy
			gotKeyExpiresDays = body.ExpiresInDays
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_key": rawAPIKey,
				"record": map[string]any{
					"id":            choiceKeyID,
					"name":          body.Name,
					"owner":         body.Owner,
					"key_prefix":    keyPrefix,
					"status":        "active",
					"request_count": 0,
					"created_by":    body.CreatedBy,
					"created_at":    "2026-11-26T00:00:00Z",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/api-keys/"+choiceKeyID+"/revoke":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         choiceKeyID,
				"name":       "CI Pipeline",
				"owner":      "platform",
				"key_prefix": keyPrefix,
				"status":     "revoked",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/v1/api-keys/"+choiceKeyID:
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": choiceKeyID})
		default:
			http.NotFound(w, r)
		}
	}))
	defer choiceSrv.Close()

	// Mock legacy artifact :9090 Admin API (NO user_capabilities)
	artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "artifact",
				"version":      "0.2.0",
				"capabilities": []string{"users", "settings", "artifacts"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []map[string]any{
					{"id": "art-u1", "username": "alice", "role": "user", "status": "pending", "artifact_count": 1, "storage_bytes": 512},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/users/art-u1/approve":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "art-u1", "status": "active"})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/users/art-u1/deny":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "art-u1", "status": "denied"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer artSrv.Close()

	// Offline service to verify partial degradation
	offlineSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	offlineURL := offlineSrv.URL
	offlineSrv.Close()

	var logBuf bytes.Buffer
	pfx := netip.MustParsePrefix("127.0.0.0/8")
	cfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		ServiceTokens: map[string]string{
			"artifact": "tok-art-secret",
			"audown":   "tok-audown-secret",
			"choice":   "tok-choice-secret",
			"broken":   "tok-broken-secret",
		},
		StaticServices: map[string]string{
			"artifact": artSrv.URL,
			"audown":   audownSrv.URL,
			"choice":   choiceSrv.URL,
			"broken":   offlineURL,
		},
	}

	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), cfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svcCli := clients.NewServiceClient(cfg, nil)
	srv, err := New(cfg, st, authenticator, nil, nil, svcCli, slog.New(slog.NewTextHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Obtain CSRF cookie from GET /access
	accPageReq := httptest.NewRequest(http.MethodGet, "/access", nil)
	accPageReq.RemoteAddr = "127.0.0.1:50300"
	accPageRec := httptest.NewRecorder()
	h.ServeHTTP(accPageRec, accPageReq)
	if accPageRec.Code != http.StatusOK {
		t.Fatalf("GET /access failed: %d", accPageRec.Code)
	}
	csrfCookie := accPageRec.Result().Cookies()[0]

	doRead := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:50301"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	doWrite := func(method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:50302"
		req.Header.Set("Origin", "http://127.0.0.1:8000")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.AddCookie(csrfCookie)
			req.Header.Set("X-CSRF-Token", csrfCookie.Value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/access/overview aggregates artifact, audown, choice + degrades gracefully on broken
	ovRec := doRead("/api/access/overview")
	if ovRec.Code != http.StatusOK || ovRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/access/overview unexpected: status=%d cc=%q body=%s", ovRec.Code, ovRec.Header().Get("Cache-Control"), ovRec.Body.String())
	}
	var ov clients.AccessOverview
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal access overview: %v", err)
	}
	if ov.Summary.TotalUsers != 2 || ov.Summary.PendingApprovals != 1 || ov.Summary.PendingInvites != 1 || ov.Summary.ActiveAPIKeys != 1 || ov.Summary.DegradedServices != 1 {
		t.Fatalf("unexpected access overview summary: %+v", ov.Summary)
	}

	// 2. Read routes work with capability checks
	if rec := doRead("/api/services/audown/invites"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), audownInviteID) {
		t.Fatalf("GET audown invites failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRead("/api/services/choice/api-keys"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), choiceKeyID) {
		t.Fatalf("GET choice api-keys failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRead("/api/services/choice/users"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for choice /users, got %d", rec.Code)
	}
	if rec := doRead("/api/services/artifact/invites"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for artifact /invites, got %d", rec.Code)
	}
	if rec := doRead("/api/services/audown/api-keys"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for audown /api-keys, got %d", rec.Code)
	}

	// 3. CSRF enforcement on new mutating routes
	if rec := doWrite(http.MethodPatch, "/api/services/audown/users/"+audownUserID, `{"status":"disabled"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on PATCH user, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/audown/invites", `{"display_name":"Eve"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on POST invite, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/choice/api-keys", `{"name":"CI"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on POST api-keys, got %d", rec.Code)
	}

	// 4. Capability enforcement blocks disallowed mutations across services
	if rec := doWrite(http.MethodPatch, "/api/services/artifact/users/art-u1", `{"status":"disabled"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for artifact PATCH user, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodDelete, "/api/services/artifact/users/art-u1", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for artifact DELETE user, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodDelete, "/api/services/artifact/users/art-u1/sessions", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for artifact DELETE sessions, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/audown/users/"+audownUserID+"/approve", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for audown approve, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/choice/invites", `{"display_name":"Eve"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for choice POST invites, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/audown/api-keys", `{"name":"CI"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for audown POST api-keys, got %d", rec.Code)
	}

	// 5. Strict path param & payload validation
	if rec := doWrite(http.MethodDelete, "/api/services/audown/users/bad%2Fid", "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal user id, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodDelete, "/api/services/audown/invites/"+strings.Repeat("a", 65), "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for overly long invite id, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPatch, "/api/services/audown/users/"+audownUserID, `{"status":"bogus"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid user status, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/audown/invites", `{"display_name":"Bad\nName"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for control char in invite display_name, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/choice/api-keys", `{"name":"CI","expires_in_days":45}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid expires_in_days, got %d", rec.Code)
	}
	if rec := doWrite(http.MethodPost, "/api/services/choice/api-keys", `{"name":"CI","unknown":true}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
	}

	// 6. Execute ALL mutations and verify operator created_by injection + Cache-Control: no-store + audit_logs
	if rec := doWrite(http.MethodPost, "/api/services/artifact/users/art-u1/approve", "", true); rec.Code != http.StatusOK {
		t.Fatalf("artifact approve failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodPost, "/api/services/artifact/users/art-u1/deny", "", true); rec.Code != http.StatusOK {
		t.Fatalf("artifact deny failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodPatch, "/api/services/audown/users/"+audownUserID, `{"status":"disabled"}`, true); rec.Code != http.StatusOK || gotPatchedStatus != "disabled" {
		t.Fatalf("audown PATCH user failed: %d status=%q body=%s", rec.Code, gotPatchedStatus, rec.Body.String())
	}
	if rec := doWrite(http.MethodDelete, "/api/services/audown/users/"+audownUserID+"/sessions", "", true); rec.Code != http.StatusOK {
		t.Fatalf("audown DELETE sessions failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodDelete, "/api/services/audown/users/"+audownUserID, "", true); rec.Code != http.StatusOK {
		t.Fatalf("audown DELETE user failed: %d %s", rec.Code, rec.Body.String())
	}

	// POST invite with spoofed created_by — server MUST overwrite with authenticated operator email!
	invRec := doWrite(http.MethodPost, "/api/services/audown/invites", `{"display_name":"Eve","ttl_hours":168,"created_by":"spoofed@evil.example"}`, true)
	if invRec.Code != http.StatusCreated {
		t.Fatalf("audown POST invite failed: %d %s", invRec.Code, invRec.Body.String())
	}
	if invRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on invite creation, got %q", invRec.Header().Get("Cache-Control"))
	}
	if gotInviteCreatedBy != "owner@cubus.sh" || gotInviteTTL == nil || *gotInviteTTL != 168 {
		t.Fatalf("expected injected created_by=owner@cubus.sh and ttl=168, got created_by=%q ttl=%v", gotInviteCreatedBy, gotInviteTTL)
	}
	if !strings.Contains(invRec.Body.String(), rawInviteURL) {
		t.Fatalf("expected response body to contain invite_url for operator modal")
	}

	if rec := doWrite(http.MethodDelete, "/api/services/audown/invites/"+audownInviteID, "", true); rec.Code != http.StatusOK {
		t.Fatalf("audown DELETE invite failed: %d %s", rec.Code, rec.Body.String())
	}

	// POST api-key with spoofed created_by — server MUST overwrite with authenticated operator email!
	keyRec := doWrite(http.MethodPost, "/api/services/choice/api-keys", `{"name":"CI Pipeline","owner":"platform","expires_in_days":90,"created_by":"spoofed@evil.example"}`, true)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("choice POST api-keys failed: %d %s", keyRec.Code, keyRec.Body.String())
	}
	if keyRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on api key creation, got %q", keyRec.Header().Get("Cache-Control"))
	}
	if gotKeyCreatedBy != "owner@cubus.sh" || gotKeyExpiresDays == nil || *gotKeyExpiresDays != 90 {
		t.Fatalf("expected injected created_by=owner@cubus.sh and expires=90, got created_by=%q expires=%v", gotKeyCreatedBy, gotKeyExpiresDays)
	}
	if !strings.Contains(keyRec.Body.String(), rawAPIKey) {
		t.Fatalf("expected response body to contain api_key for operator modal")
	}

	if rec := doWrite(http.MethodPost, "/api/services/choice/api-keys/"+choiceKeyID+"/revoke", "", true); rec.Code != http.StatusOK {
		t.Fatalf("choice POST revoke failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWrite(http.MethodDelete, "/api/services/choice/api-keys/"+choiceKeyID, "", true); rec.Code != http.StatusOK {
		t.Fatalf("choice DELETE api-key failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Audit log completeness + ZERO secret leakage in audit_logs and server logs!
	audRec := doRead("/api/audit?limit=100")
	if audRec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit failed: %d", audRec.Code)
	}
	auditBody := audRec.Body.String()
	for _, secret := range []string{rawInviteTok, rawInviteURL, rawAPIKey} {
		if strings.Contains(auditBody, secret) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked into audit_logs!", secret)
		}
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked into server logs!", secret)
		}
	}

	var audResp struct {
		AuditLogs []store.AuditLog `json:"audit_logs"`
	}
	if err := json.Unmarshal(audRec.Body.Bytes(), &audResp); err != nil {
		t.Fatalf("unmarshal audit logs: %v", err)
	}
	seenActions := map[string]store.AuditLog{}
	for _, row := range audResp.AuditLogs {
		seenActions[row.Action] = row
	}
	wantActions := []string{
		"user_approve",
		"user_deny",
		"user.status_update",
		"user.sessions_revoke",
		"user.delete",
		"invite.create",
		"invite.delete",
		"api_key.create",
		"api_key.revoke",
		"api_key.delete",
	}
	for _, act := range wantActions {
		if _, ok := seenActions[act]; !ok {
			t.Fatalf("missing expected audit action %q in %+v", act, seenActions)
		}
	}
	// Verify non-secret metadata IS captured cleanly on invite.create and api_key.create
	invAudit := seenActions["invite.create"]
	if invAudit.TargetID != audownInviteID || !strings.Contains(string(invAudit.Details), `"display_name":"Eve"`) || !strings.Contains(string(invAudit.Details), `"ttl_hours":168`) {
		t.Fatalf("unexpected invite.create audit record: %+v details=%s", invAudit, string(invAudit.Details))
	}
	keyAudit := seenActions["api_key.create"]
	if keyAudit.TargetID != choiceKeyID || !strings.Contains(string(keyAudit.Details), `"key_prefix":"`+keyPrefix+`"`) || !strings.Contains(string(keyAudit.Details), `"owner":"platform"`) {
		t.Fatalf("unexpected api_key.create audit record: %+v details=%s", keyAudit, string(keyAudit.Details))
	}
}

func TestOverviewHardwareTelemetryPassThroughAndCSP(t *testing.T) {
	systemPayload := map[string]any{
		"collected_at": "2026-11-28T14:40:00Z",
		"host": map[string]any{
			"hostname":       "cubus-host",
			"os":             "Ubuntu 24.04",
			"kernel":         "6.8.0",
			"uptime_seconds": 86400,
		},
		"cpu": map[string]any{
			"usage_pct": 12.5,
			"cores":     8,
			"load_1":    0.42,
			"load_5":    0.35,
			"load_15":   0.28,
			"freq_mhz":  800,
			"governor":  "powersave",
		},
		"memory": map[string]any{
			"total_bytes": 16 << 30,
			"used_bytes":  4 << 30,
			"usage_pct":   25.0,
		},
		"disk": map[string]any{
			"mount_hint":      "/",
			"total_bytes":     500 << 30,
			"used_bytes":      100 << 30,
			"available_bytes": 400 << 30,
			"usage_pct":       20.0,
		},
		"fans": []map[string]any{
			{"chip": "nct6793", "name": "fan1", "rpm": 0, "pwm_pct": 20, "mode": "auto"},
			{"chip": "nct6793", "name": "fan2", "label": "CPU <script>alert(1)</script>", "rpm": 424, "pwm_pct": 13, "mode": "auto"},
		},
		"gpu": map[string]any{
			"available": true,
			"devices": []map[string]any{
				{
					"index":          0,
					"name":           "NVIDIA GeForce RTX 3060",
					"uuid":           "GPU-1234",
					"util_pct":       18.0,
					"mem_used_mib":   512.0,
					"mem_total_mib":  12288.0,
					"temp_c":         44.0,
					"power_draw_w":   10.6,
					"power_limit_w":  120.0,
					"driver_version": "550.54",
					"fan_speed_pct":  37,
					"pstate":         "P8",
					"clock_gpu_mhz":  139,
					"clock_mem_mhz":  405,
				},
			},
		},
		"power": map[string]any{
			"gpu_draw_w":  10.6,
			"gpu_limit_w": 120.0,
			"cpu_draw_w":  14.2,
		},
		"network": map[string]any{
			"updated_at": "2026-11-28T14:40:00Z",
			"stale":      false,
			"wifi": map[string]any{
				"interface":        "wlp3s0",
				"connected":        true,
				"ssid":             `Evil"><img src=x onerror=alert(1)>`,
				"freq_mhz":         5805,
				"signal_dbm":       -41,
				"rx_bitrate_mbps":  600.4,
				"tx_bitrate_mbps":  432.4,
				"ipv4":             "192.168.1.42",
				"rx_bytes_per_sec": 125000,
				"tx_bytes_per_sec": 48200,
			},
			"interfaces": []map[string]any{
				{"name": "wlp3s0", "type": "wifi", "state": "up", "ipv4": "192.168.1.42", "rx_bytes": 1024, "tx_bytes": 2048, "rx_bytes_per_sec": 125000, "tx_bytes_per_sec": 48200},
				{"name": "enp2s0", "type": "ethernet", "state": "down", "rx_bytes": 0, "tx_bytes": 0},
				{"name": "tailscale0", "type": "vpn", "state": "up", "ipv4": "100.64.0.1", "rx_bytes": 4096, "tx_bytes": 8192},
			},
		},
		"history": []any{},
	}

	opsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ops/v1/system":
			_ = json.NewEncoder(w).Encode(systemPayload)
		case "/ops/v1/containers":
			_ = json.NewEncoder(w).Encode(map[string]any{"containers": []any{}})
		case "/ops/v1/services":
			_ = json.NewEncoder(w).Encode(map[string]any{"services": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer opsSrv.Close()

	pfx := netip.MustParsePrefix("127.0.0.0/8")
	cfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		OpsAgentURL:      opsSrv.URL,
	}

	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), cfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opsCli := clients.NewOpsClient(cfg.OpsAgentURL, "")
	svcCli := clients.NewServiceClient(cfg, opsCli)
	srv, err := New(cfg, st, authenticator, opsCli, nil, svcCli, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Verify GET / serves strict CSP + hw-details-row without inline styles or handlers.
	pageReq := httptest.NewRequest(http.MethodGet, "/", nil)
	pageReq.RemoteAddr = "127.0.0.1:50399"
	pageRec := httptest.NewRecorder()
	h.ServeHTTP(pageRec, pageReq)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET / returned %d: %s", pageRec.Code, pageRec.Body.String())
	}
	if csp := pageRec.Header().Get("Content-Security-Policy"); csp != adminCSP {
		t.Fatalf("GET / unexpected CSP %q (want %q)", csp, adminCSP)
	}
	if !strings.Contains(pageRec.Body.String(), `id="hw-details-row"`) {
		t.Fatalf("GET / missing hw-details-row element")
	}

	// Verify /api/overview preserves all new hardware telemetry fields intact with strict API headers.
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.RemoteAddr = "127.0.0.1:50400"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview returned %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("GET /api/overview unexpected Content-Type %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /api/overview unexpected Cache-Control %q", cc)
	}

	var parsed struct {
		System struct {
			CPU struct {
				FreqMHz  float64 `json:"freq_mhz"`
				Governor string  `json:"governor"`
			} `json:"cpu"`
			Fans []struct {
				Chip   string   `json:"chip"`
				Name   string   `json:"name"`
				Label  string   `json:"label"`
				RPM    int      `json:"rpm"`
				PWMPct *float64 `json:"pwm_pct"`
				Mode   string   `json:"mode"`
			} `json:"fans"`
			GPU struct {
				Devices []struct {
					FanSpeedPct *float64 `json:"fan_speed_pct"`
					PState      string   `json:"pstate"`
					ClockGPUMHz *float64 `json:"clock_gpu_mhz"`
					ClockMemMHz *float64 `json:"clock_mem_mhz"`
				} `json:"devices"`
			} `json:"gpu"`
			Power *struct {
				GPUDrawW  *float64 `json:"gpu_draw_w"`
				GPULimitW *float64 `json:"gpu_limit_w"`
				CPUDrawW  *float64 `json:"cpu_draw_w"`
			} `json:"power"`
			Network *struct {
				Stale bool `json:"stale"`
				WiFi  *struct {
					Interface     string  `json:"interface"`
					Connected     bool    `json:"connected"`
					SSID          string  `json:"ssid"`
					FreqMHz       float64 `json:"freq_mhz"`
					SignalDBM     int     `json:"signal_dbm"`
					RxBitrateMbps float64 `json:"rx_bitrate_mbps"`
					TxBitrateMbps float64 `json:"tx_bitrate_mbps"`
					IPv4          string  `json:"ipv4"`
				} `json:"wifi"`
				Interfaces []struct {
					Name  string `json:"name"`
					State string `json:"state"`
				} `json:"interfaces"`
			} `json:"network"`
		} `json:"system"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode /api/overview: %v", err)
	}
	if parsed.System.CPU.FreqMHz != 800 || parsed.System.CPU.Governor != "powersave" {
		t.Fatalf("unexpected cpu freq/governor: %+v", parsed.System.CPU)
	}
	if len(parsed.System.Fans) != 2 || parsed.System.Fans[0].RPM != 0 || parsed.System.Fans[1].RPM != 424 ||
		parsed.System.Fans[0].PWMPct == nil || *parsed.System.Fans[0].PWMPct != 20 {
		t.Fatalf("unexpected fans: %+v", parsed.System.Fans)
	}
	if len(parsed.System.GPU.Devices) != 1 || parsed.System.GPU.Devices[0].PState != "P8" ||
		parsed.System.GPU.Devices[0].FanSpeedPct == nil || *parsed.System.GPU.Devices[0].FanSpeedPct != 37 ||
		parsed.System.GPU.Devices[0].ClockGPUMHz == nil || *parsed.System.GPU.Devices[0].ClockGPUMHz != 139 ||
		parsed.System.GPU.Devices[0].ClockMemMHz == nil || *parsed.System.GPU.Devices[0].ClockMemMHz != 405 {
		t.Fatalf("unexpected gpu device telemetry: %+v", parsed.System.GPU.Devices)
	}
	if parsed.System.Power == nil || parsed.System.Power.GPUDrawW == nil || *parsed.System.Power.GPUDrawW != 10.6 ||
		parsed.System.Power.CPUDrawW == nil || *parsed.System.Power.CPUDrawW != 14.2 {
		t.Fatalf("unexpected power telemetry: %+v", parsed.System.Power)
	}
	if parsed.System.Network == nil || parsed.System.Network.WiFi == nil ||
		parsed.System.Network.WiFi.FreqMHz != 5805 || parsed.System.Network.WiFi.SignalDBM != -41 ||
		len(parsed.System.Network.Interfaces) != 3 {
		t.Fatalf("unexpected network telemetry: %+v", parsed.System.Network)
	}

	// Verify /api/stream/metrics connects with proper SSE headers when ops-agent returns the extended payload.
	sCtx, sCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer sCancel()
	sReq := httptest.NewRequest(http.MethodGet, "/api/stream/metrics", nil).WithContext(sCtx)
	sReq.RemoteAddr = "127.0.0.1:50401"
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, sReq)
	if sRec.Code != http.StatusOK || !strings.Contains(sRec.Header().Get("Content-Type"), "text/event-stream") ||
		sRec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected /api/stream/metrics response: %d headers=%v", sRec.Code, sRec.Header())
	}
}

func TestServiceStatsEndpointAuthCapabilityAndValidation(t *testing.T) {
	var upstreamMode atomic.Value
	upstreamMode.Store("structured")
	var plainStatsHits atomic.Int32

	indexerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-indexer" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "indexer",
				"version":      "1.2.0",
				"capabilities": []string{"settings", "stats"},
				"endpoints": map[string]string{
					"stats": "GET /admin/v1/stats",
				},
			})
		case "/admin/v1/stats":
			switch upstreamMode.Load().(string) {
			case "structured":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"summary": "Indexing active",
					"progress": []map[string]any{
						{"label": "Primary Pass", "current": 420, "total": 1000, "detail": "phase: scan"},
					},
					"metrics": []map[string]any{
						{"label": "Workers", "value": 4},
						{"label": "Errors", "value": "0"},
					},
				})
			case "fallback":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"queue_depth": 12,
					"healthy":     true,
					"mode":        "idle",
				})
			case "oversized":
				_, _ = w.Write([]byte(`{"summary":"` + strings.Repeat("x", (256<<10)+64) + `"}`))
			case "invalid":
				_, _ = w.Write([]byte(`not-json`))
			case "array":
				_, _ = w.Write([]byte(`["not","an","object"]`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer indexerSrv.Close()

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/v1/manifest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":      "plain",
				"version":      "1.0.0",
				"capabilities": []string{"settings"},
			})
		case "/admin/v1/stats":
			plainStatsHits.Add(1)
			_, _ = w.Write([]byte(`{"summary":"blocked"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer plainSrv.Close()

	pfx := netip.MustParsePrefix("127.0.0.0/8")
	devCfg := config.Config{
		PublicBaseURL:    "http://127.0.0.1:8000",
		PublicIsLoopback: true,
		AuthMode:         config.AuthModeDev,
		DevAuthEmail:     "owner@cubus.sh",
		AllowedEmails:    map[string]struct{}{"owner@cubus.sh": {}},
		AdminNetworkCIDR: &pfx,
		ServiceTokens: map[string]string{
			"indexer": "tok-indexer",
			"plain":   "tok-plain",
		},
		StaticServices: map[string]string{
			"indexer": indexerSrv.URL,
			"plain":   plainSrv.URL,
		},
	}

	st := store.NewMemoryStore()
	authenticator, err := auth.NewAuthenticator(context.Background(), devCfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svcCli := clients.NewServiceClient(devCfg, nil)
	srv, err := New(devCfg, st, authenticator, nil, nil, svcCli, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Auth required: non-loopback rejected in dev mode (403)
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/services/indexer/stats", nil)
	unauthReq.RemoteAddr = "203.0.113.9:50000"
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated non-loopback request, got %d", unauthRec.Code)
	}

	// 1b. Auth required in Google mode: unauthenticated API request returns 401
	googleCfg := devCfg
	googleCfg.AuthMode = config.AuthModeGoogle
	googleCfg.GoogleClientID = "cid"
	googleCfg.GoogleClientSecret = "csec"
	googleAuth, err := auth.NewAuthenticator(context.Background(), googleCfg, st, auth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	googleSrv, err := New(googleCfg, st, googleAuth, nil, nil, svcCli, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gReq := httptest.NewRequest(http.MethodGet, "/api/services/indexer/stats", nil)
	gReq.RemoteAddr = "127.0.0.1:50500"
	gRec := httptest.NewRecorder()
	googleSrv.Handler().ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated Google-mode stats request, got %d", gRec.Code)
	}

	doGet := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:50501"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. Happy path (structured stats payload + Cache-Control: no-store)
	rec := doGet("/api/services/indexer/stats")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/services/indexer/stats failed: %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected application/json Content-Type, got %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"Primary Pass"`) || !strings.Contains(rec.Body.String(), `"Indexing active"`) {
		t.Fatalf("unexpected stats body: %s", rec.Body.String())
	}

	// 3. Fallback primitive JSON object passes through intact
	upstreamMode.Store("fallback")
	recFallback := doGet("/api/services/indexer/stats")
	if recFallback.Code != http.StatusOK || !strings.Contains(recFallback.Body.String(), `"queue_depth":12`) {
		t.Fatalf("unexpected fallback stats response: %d %s", recFallback.Code, recFallback.Body.String())
	}

	// 4. Capability missing -> 403 and upstream /admin/v1/stats never invoked
	recNoCap := doGet("/api/services/plain/stats")
	if recNoCap.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when stats capability missing, got %d %s", recNoCap.Code, recNoCap.Body.String())
	}
	if plainStatsHits.Load() != 0 {
		t.Fatalf("expected 0 upstream calls to plain /admin/v1/stats, got %d", plainStatsHits.Load())
	}

	// 5. Unknown service -> 404; invalid service name -> 400
	if recGhost := doGet("/api/services/unknownsvc/stats"); recGhost.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown service, got %d %s", recGhost.Code, recGhost.Body.String())
	}
	if recBad := doGet("/api/services/bad.name/stats"); recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid service name, got %d %s", recBad.Code, recBad.Body.String())
	}

	// 6. Oversized, invalid JSON, and non-object JSON -> 502
	for _, mode := range []string{"oversized", "invalid", "array"} {
		upstreamMode.Store(mode)
		badRec := doGet("/api/services/indexer/stats")
		if badRec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 for upstream mode %q, got %d %s", mode, badRec.Code, badRec.Body.String())
		}
	}

	// 7. Service SSR page renders cleanly under strict CSP
	pageRec := doGet("/services/indexer")
	if pageRec.Code != http.StatusOK || pageRec.Header().Get("Content-Security-Policy") != adminCSP {
		t.Fatalf("unexpected /services/indexer response: %d csp=%q", pageRec.Code, pageRec.Header().Get("Content-Security-Policy"))
	}
}
