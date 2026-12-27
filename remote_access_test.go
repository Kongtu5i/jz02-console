package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestRemoteManagement(t *testing.T) {
	const local = "https://127.0.0.1:8443"
	const external = "https://panel.example.com:28443"
	const page = sakuraModulePath + "?tab=remote"
	dir := t.TempDir()
	file := filepath.Join(dir, "remote-access.json")
	credential, err := issueGeneratedPassword()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := parseAdmin("owner", credential.Verifier)
	if err != nil {
		t.Fatal(err)
	}
	makeHandler := func(a adminCredential) http.Handler {
		h, err := newConsole(consoleConfig{Admin: a, AdminPath: filepath.Join(dir, "admin.json")}, map[string]bool{"127.0.0.1": true, "192.168.68.1": true, "localhost": true}, []Module{newSakuraModule("missing")})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := makeHandler(admin)
	var cookie *http.Cookie
	request := func(dst, origin string, form url.Values, want int) *httptest.ResponseRecorder {
		t.Helper()
		method := "GET"
		if form != nil {
			method = "POST"
		}
		r := httptest.NewRequest(method, dst, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, dst, w.Code, want)
		}
		return w
	}
	login := url.Values{"username": {"owner"}, "password": {credential.Password}}
	request(external+"/login", "", nil, 403)
	request(local+page, "", nil, 303)
	cookie = request(local+"/login", local, login, 303).Result().Cookies()[0]
	get := request(local+page, "", nil, 200)
	field := func(name string) string {
		m := regexp.MustCompile(`name="` + name + `" value="([^"]+)"`).FindStringSubmatch(get.Body.String())
		if len(m) != 2 {
			t.Fatalf("missing %s", name)
		}
		return m[1]
	}
	form := url.Values{"action": {"remote"}, "revision": {field("revision")}, "csrf": {"bad"}, "enabled": {"1"}, "name": {"主入口", "备用"}, "domain": {"Panel.Example.com", "off.example.com"}, "port": {"28443", "443"}, "active": {"1", "0"}}
	request(local+page, local, form, 403)
	form.Set("csrf", field("csrf"))
	request(local+page, external, form, 403)
	request(local+page, local, form, 303)
	request(local+page, local, form, 409)
	raw, err := os.ReadFile(file)
	var cfg remoteConfig
	if err != nil || json.Unmarshal(raw, &cfg) != nil || !cfg.Enabled || len(cfg.Hosts) != 2 || cfg.Hosts[0].Domain != "panel.example.com" {
		t.Fatal("web save missing", err)
	}
	if info, err := os.Stat(file); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatal("file permissions", err)
	}
	for _, dst := range []string{"https://off.example.com", "https://panel.example.com", "https://panel.example.com:8443", "https://panel.example.com.evil:28443", "http://panel.example.com:28443"} {
		request(dst+"/login", "", nil, 403)
	}
	request(external+"/setup", "", nil, 403)
	cookie = nil
	request(external+"/login", "", nil, 200)
	request(external+page, "", nil, 303)
	request(external+"/login", local, login, 403)
	cookie = request(external+"/login", external, login, 303).Result().Cookies()[0]
	get = request(external+page, "", nil, 200)
	if !strings.Contains(get.Body.String(), external) || !strings.Contains(get.Body.String(), "remote-access.js") {
		t.Fatal("missing link or script")
	}
	form.Set("csrf", field("csrf"))
	form.Set("revision", field("revision"))
	request(external+page, local, form, 403)
	form.Del("enabled")
	if res := request(external+page, external, form, 200); !strings.Contains(res.Body.String(), "当前地址已停用") {
		t.Fatal("missing self-revocation confirmation")
	}
	request(external+page, "", nil, 403)
	disabled, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(disabled), "panel.example.com") {
		t.Fatal("disabling erased the allowlist")
	}
	form.Set("enabled", "1")
	write := func(data string) {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(string(raw))
	request(external+page, "", nil, 200)
	write(`{"enabled":true,"allowedHosts":[{"name":"新入口","domain":"other.example.com","port":443,"enabled":true}]}`)
	request(external+page, "", nil, 403)
	const other = "https://other.example.com"
	request(other+":443/login", "", nil, 303)
	get = request(other+page, "", nil, 200)
	if !strings.Contains(get.Body.String(), "新入口") {
		t.Fatal("manual edit not reflected")
	}
	request(other+page, other, form, 409)
	write(`{"enabled":true,"allowedHosts":[{"domain":"*.example.com","port":443,"enabled":true}]}`)
	if !strings.Contains(request(other+page, "", nil, 200).Body.String(), "仍使用上次有效配置") {
		t.Fatal("invalid file silently applied")
	}
	request(external+page, "", nil, 403)
	write(string(raw))
	h = makeHandler(admin)
	cookie = nil
	request(external+"/login", "", nil, 200)
	h = makeHandler(adminCredential{})
	request(external+"/setup", "", nil, 403)
	request(external+"/login", "", nil, 403)
	h = makeHandler(admin)
	write(`{"enabled":false,"allowedHosts":[]}`)
	request(external+"/login", "", nil, 403)
	write(string(raw))
	request(external+"/login", "", nil, 200)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	request(external+"/login", "", nil, 403)
	for _, addr := range []string{local, "https://localhost:8443", "https://192.168.68.1:8443"} {
		request(addr+"/login", "", nil, 200)
	}
	r := httptest.NewRequest("GET", local+"/login", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("proxied local authority accepted")
	}
}

func TestRemoteValidation(t *testing.T) {
	for _, domain := range []string{"*", "*.example.com", "localhost", "192.168.0.1", "https://example.com", "a.example:443", "name@example.com", "a.example/", "foo..bar", "-bad.tld", "[::1]", "a.example."} {
		c := remoteConfig{Hosts: []remoteHost{{Domain: domain, Port: 443}}}
		if c.validate() == nil {
			t.Errorf("accepted %q", domain)
		}
	}
	for _, port := range []int{-1, 0, 65536, 443} {
		c := remoteConfig{Hosts: []remoteHost{{Domain: "abc.example", Port: 443}, {Domain: "ABC.EXAMPLE", Port: port}}}
		if c.validate() == nil {
			t.Errorf("accepted invalid or duplicate port %d", port)
		}
	}
}
