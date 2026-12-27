package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const remoteLimit = 16

type remoteHost struct {
	Name    string `json:"name"`
	Domain  string `json:"domain"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
}

func (h remoteHost) URL() string {
	if h.Port == 443 {
		return "https://" + h.Domain
	}
	return "https://" + net.JoinHostPort(h.Domain, strconv.Itoa(h.Port))
}

type remoteConfig struct {
	Enabled bool         `json:"enabled"`
	Hosts   []remoteHost `json:"allowedHosts"`
}

func (c remoteConfig) validate() error {
	if len(c.Hosts) > remoteLimit {
		return fmt.Errorf("最多保存 %d 个管理地址。", remoteLimit)
	}
	seen := make(map[string]bool)
	for i := range c.Hosts {
		h := &c.Hosts[i]
		h.Name = strings.TrimSpace(h.Name)
		h.Domain = strings.ToLower(strings.TrimSpace(h.Domain))
		if utf8.RuneCountInString(h.Name) > 32 || strings.IndexFunc(h.Name, unicode.IsControl) >= 0 {
			return fmt.Errorf("第 %d 项的备注最多 32 个字符，不能包含控制字符。", i+1)
		}
		dot := strings.LastIndexByte(h.Domain, '.')
		if dot < 1 || !validRelayHost(h.Domain) || strings.Trim(h.Domain[dot+1:], "0123456789") == "" {
			return fmt.Errorf("第 %d 项请填写完整域名，不含协议、端口、路径或通配符。", i+1)
		}
		if h.Port < 1 || h.Port > 65535 {
			return fmt.Errorf("第 %d 项端口应为 1 至 65535。", i+1)
		}
		if seen[h.URL()] {
			return fmt.Errorf("第 %d 项的域名和端口重复。", i+1)
		}
		seen[h.URL()] = true
	}
	return nil
}

func (c remoteConfig) allows(authority string) bool {
	if !c.Enabled {
		return false
	}
	host := strings.ToLower(authority)
	port := "443"
	if strings.Contains(host, ":") {
		var err error
		host, port, err = net.SplitHostPort(host)
		if err != nil || strings.ContainsAny(authority, "[]") {
			return false
		}
	}
	for _, h := range c.Hosts {
		if h.Enabled && h.Domain == host && strconv.Itoa(h.Port) == port {
			return true
		}
	}
	return false
}

// A proxy must preserve the public authority. Forwarding headers never grant access.
func forwardedRequest(r *http.Request) bool {
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if len(r.Header.Values(key)) > 0 {
			return true
		}
	}
	return false
}

type remoteAccessKey struct{}
type remoteRequest struct {
	*remoteAccess
	external bool
}

func remoteFor(r *http.Request) remoteRequest {
	if req, ok := r.Context().Value(remoteAccessKey{}).(remoteRequest); ok {
		return req
	}
	return remoteRequest{remoteAccess: &remoteAccess{}}
}

type remoteView struct {
	remoteConfig
	Revision string
	Warning  string
}

func (v remoteView) Limit() int            { return remoteLimit }
func (v remoteView) EmptyHost() remoteHost { return remoteHost{Enabled: true} }

type remoteAccess struct {
	mu   sync.Mutex
	path string
	last remoteView // published snapshots are immutable
}

func newRemoteAccess(adminPath string) *remoteAccess {
	a := &remoteAccess{}
	if adminPath != "" {
		a.path = filepath.Join(filepath.Dir(adminPath), "remote-access.json")
		if filepath.Clean(adminPath) == a.path {
			a.path = ""
		}
	}
	a.snapshot()
	return a
}

func (a *remoteAccess) allows(host string) bool { return a.snapshot().allows(host) }

func (a *remoteAccess) snapshot() remoteView {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loadLocked()
}

// Read on use so a revoked address is rejected on the next request, including
// on keep-alive connections. Only parse when the bounded file contents change.
func (a *remoteAccess) loadLocked() remoteView {
	if a.path == "" {
		return remoteView{Warning: "请先为管理台设置独立的管理员状态目录（-admin-state）。"}
	}
	info, err := os.Lstat(a.path)
	if errors.Is(err, os.ErrNotExist) {
		a.last = remoteView{Revision: "missing"}
		return a.last
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32<<10 {
		return a.failedRead()
	}
	data, err := readBoundedFile(a.path, 32<<10)
	if err != nil {
		return a.failedRead()
	}
	revision := fmt.Sprintf("%x", sha256.Sum256(data))
	if revision == a.last.Revision {
		return a.last
	}
	var cfg remoteConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !utf8.Valid(data) || dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.Hosts == nil {
		return a.invalid(revision, "请检查 JSON 格式及 allowedHosts 数组。")
	}
	if err := cfg.validate(); err != nil {
		return a.invalid(revision, err.Error())
	}
	a.last = remoteView{remoteConfig: cfg, Revision: revision}
	return a.last
}

func (a *remoteAccess) failedRead() remoteView {
	return remoteView{remoteConfig: a.last.remoteConfig, Warning: "无法读取 remote-access.json，仍使用上次有效配置。请检查文件类型、大小和权限。"}
}

func (a *remoteAccess) invalid(revision, message string) remoteView {
	a.last.Revision = revision
	a.last.Warning = "remote-access.json 无效，仍使用上次有效配置。" + message
	return a.last
}

func (a *remoteAccess) save(revision string, cfg remoteConfig) (int, string) {
	if err := cfg.validate(); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current := a.loadLocked()
	if current.Revision == "" || current.Revision != revision {
		return http.StatusConflict, "配置已变更或不可读取，请核对最新设置后再保存。"
	}
	if err := savePrivateJSON(a.path, cfg, false); err != nil {
		return http.StatusInternalServerError, "无法保存 remote-access.json，请检查管理台状态目录的权限和剩余空间。"
	}
	a.last = remoteView{remoteConfig: cfg}
	return http.StatusSeeOther, ""
}

func remoteForm(f url.Values) (remoteConfig, error) {
	n := len(f["domain"])
	cfg := remoteConfig{Enabled: f.Get("enabled") == "1", Hosts: make([]remoteHost, 0, n)}
	if n > remoteLimit || len(f["revision"]) != 1 || len(f["enabled"]) > 1 || (len(f["enabled"]) == 1 && !cfg.Enabled) ||
		len(f["name"]) != n || len(f["port"]) != n || len(f["active"]) != n {
		return cfg, errors.New("白名单表单不完整，请刷新后重新填写。")
	}
	for i, domain := range f["domain"] {
		name, port, active := f["name"][i], f["port"][i], f["active"][i]
		if domain == "" && name == "" && port == "" {
			continue
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || (active != "1" && active != "0") {
			return cfg, fmt.Errorf("请检查第 %d 项的端口和状态。", i+1)
		}
		cfg.Hosts = append(cfg.Hosts, remoteHost{Name: name, Domain: domain, Port: int(p), Enabled: active == "1"})
	}
	return cfg, nil
}
