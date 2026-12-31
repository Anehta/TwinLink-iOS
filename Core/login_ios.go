// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"errors"
	nb "github.com/netbirdio/netbird/client/ios/NetBirdSDK"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Authentication runs only in the containing application. Only the serialized
// device identity is persisted by Swift, never the submitted one-time key.
type enrollment struct {
	mu                        sync.Mutex
	auth                      *nb.Auth
	challenge, code, identity string
	failed                    bool
}

var signin struct {
	sync.Mutex
	pending *enrollment
}

func (a *enrollment) Open(link, code string) {
	if !httpsURL(link) {
		a.OnError(nil)
		a.auth.Stop()
		return
	}
	a.mu.Lock()
	a.challenge, a.code = link, code
	a.mu.Unlock()
}
func (a *enrollment) OnLoginSuccess() {}
func (a *enrollment) OnSuccess() {
	v, e := a.auth.GetConfigJSON()
	a.mu.Lock()
	a.identity = v
	a.failed = e != nil || v == ""
	a.mu.Unlock()
}
func (a *enrollment) OnError(error) {
	a.mu.Lock()
	a.failed = true
	a.mu.Unlock()
}
func beginLogin(q Request) (fields, error) {
	u, e := url.Parse(strings.TrimSpace(q.Management))
	if e != nil || !httpsURL(q.Management) || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Path != "" && u.Path != "/" {
		return nil, errors.New("请填写完整的 HTTPS 管理地址，可包含端口")
	}
	if q.Device == "" || len(q.Device) > 63 || strings.ContainsAny(q.Device, "\n\r\x00") {
		return nil, errors.New("请填写设备名称")
	}
	if q.Method != "sso" && q.Method != "key" {
		return nil, errors.New("请选择登录方式")
	}
	if q.Method == "key" && strings.TrimSpace(q.Key) == "" {
		return nil, errors.New("请输入一次性 Setup Key")
	}
	signin.Lock()
	defer signin.Unlock()
	if previous := signin.pending; previous != nil {
		previous.auth.Stop()
		signin.pending = nil
	}
	u.Path = ""
	a, e := nb.NewAuth("", u.String(), nil)
	if e != nil {
		return nil, errors.New("NetBird 拒绝了管理地址")
	}
	if q.Identity != "" && a.SetConfigFromJSON(q.Identity) != nil {
		a.Stop()
		return nil, errors.New("无法复用此设备身份，请重新添加")
	}
	s := &enrollment{auth: a}
	signin.pending = s
	if q.Method == "sso" {
		a.LoginInteractive(s, s, true, q.Device)
	} else {
		a.LoginWithSetupKeyAndSaveConfig(s, strings.TrimSpace(q.Key), q.Device)
	}
	time.AfterFunc(10*time.Minute, func() {
		signin.Lock()
		defer signin.Unlock()
		if signin.pending == s {
			s.auth.Stop()
			signin.pending = nil
		}
	})
	return fields{}, nil
}
func pollLogin(cancel bool) (fields, error) {
	signin.Lock()
	defer signin.Unlock()
	s := signin.pending
	if cancel {
		if s != nil {
			s.auth.Stop()
			signin.pending = nil
		}
		return fields{}, nil
	}
	if s == nil {
		return nil, errors.New("登录已取消或超时")
	}
	s.mu.Lock()
	identity, failed, link, code := s.identity, s.failed, s.challenge, s.code
	s.mu.Unlock()
	if failed || identity != "" {
		s.auth.Stop()
		signin.pending = nil
	}
	if failed {
		return nil, errors.New("登录失败。请检查管理地址、TLS 证书、设备授权或 Setup Key 的有效期")
	}
	return fields{"identity": identity, "link": link, "code": code}, nil
}
