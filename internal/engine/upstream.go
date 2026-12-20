package engine

import (
	"net"
	"sync"
	"time"
)

const upstreamConnectTimeout = 10 * time.Second

type UpstreamDialer struct {
	mu        sync.Mutex
	pType     string
	pAddr     string
	username  string
	password  string
	cached    Dialer
	cachedKey string
}

func NewUpstreamDialer(pType, pAddr, username, password string) *UpstreamDialer {
	return &UpstreamDialer{pType: pType, pAddr: pAddr, username: username, password: password}
}
func (u *UpstreamDialer) Update(pType, pAddr, username, password string) {
	u.mu.Lock()
	u.pType = pType
	u.pAddr = pAddr
	u.username = username
	u.password = password
	u.cached = nil
	u.cachedKey = ""
	u.mu.Unlock()
}
func (u *UpstreamDialer) Current() (string, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.pType, u.pAddr
}

// upstreamCacheKey 生成 dialer 缓存键。凭据必须参与：只按 "type://addr" 缓存的话，
// 改了密码仍会复用旧 dialer，新凭据永远不生效——表现出来就是"配了认证却没用"。
// 用 NUL 分隔而非直接拼接，否则地址与凭据会互相冒充（"h:1"+"u" 与 "h:1u"+"" 同键）。
func upstreamCacheKey(pType, pAddr, username, password string) string {
	return pType + "://" + pAddr + "\x00" + username + "\x00" + password
}

// 构造连接器不发起网络请求。取配置和写入缓存使用同一把锁，避免热更新时写回旧连接器。
func (u *UpstreamDialer) Dialer() (Dialer, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	key := upstreamCacheKey(u.pType, u.pAddr, u.username, u.password)
	if u.cached != nil && u.cachedKey == key {
		return u.cached, nil
	}
	forward := &net.Dialer{Timeout: upstreamConnectTimeout, KeepAlive: 30 * time.Second}
	var d Dialer
	var err error
	if u.pType == "http" {
		d, err = NewHTTPProxy(u.pAddr, u.username, u.password, forward)
	} else {
		d, err = NewSOCKS5("tcp", u.pAddr, u.username, u.password, forward)
	}
	if err == nil {
		u.cached, u.cachedKey = d, key
	}
	return d, err
}
func (u *UpstreamDialer) Dial(network, addr string) (net.Conn, error) {
	d, err := u.Dialer()
	if err != nil {
		return nil, err
	}
	return d.Dial(network, addr)
}
