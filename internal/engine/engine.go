package engine

import (
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/CFM503/goPass/internal/config"
	"github.com/CFM503/goPass/internal/version"
)

type Engine struct {
	cfg         *config.Config
	cfgMu       sync.RWMutex
	tracker     *ConnTracker
	tproxy      *TProxy
	interceptor *Interceptor
	Stats       *Stats
	wg          sync.WaitGroup
}

type Stats struct {
	PID         int
	connections atomic.Int64
}

func (s *Stats) Snapshot() (int, int) {
	return s.PID, int(s.connections.Load())
}

func New(cfg *config.Config) (*Engine, error) {
	stats := &Stats{PID: os.Getpid()}
	return &Engine{
		cfg:     cfg,
		tracker: NewConnTracker(cfg.System.ConnTrackGCInterval, cfg.System.ConnTrackTTL, uint16(cfg.System.TProxyPort)),
		Stats:   stats,
	}, nil
}

func (e *Engine) Start() error {
	log.Printf("[Engine] GoPass %s starting, PID=%d", version.Version, e.Stats.PID)

	proxyAddr, proxyType, proxyUser, proxyPass := "", "", "", ""
	for _, srv := range e.cfg.Outbounds.Servers {
		if srv.Type == "socks5" || srv.Type == "http" {
			proxyAddr = net.JoinHostPort(srv.Address, strconv.Itoa(srv.Port))
			proxyType = srv.Type
			// 上游账号密码必须一起带过去，否则 config.json 里配的认证
			// 会被静默忽略，上游要求认证时白名单程序全部断网且无提示。
			proxyUser, proxyPass = srv.Username, srv.Password
			break
		}
	}
	if proxyAddr == "" {
		return fmt.Errorf("no socks5 or http upstream configured")
	}

	proxyHost, proxyPort, err := parseAddr(proxyAddr)
	if err != nil {
		return fmt.Errorf("invalid upstream address: %w", err)
	}

	tp, err := NewTProxy(e.tracker, proxyType, proxyAddr, proxyUser, proxyPass, e.Stats, e.cfg.Performance, e.cfg.System.TProxyPort)
	if err != nil {
		return fmt.Errorf("TProxy 初始化失败：%w", err)
	}

	i := NewInterceptor(e.tracker, proxyFilterIP(proxyHost), uint16(proxyPort), uint16(e.cfg.System.TProxyPort), e.cfg.ProcessWhitelist)
	if err := i.preflight(); err != nil {
		_ = tp.Close()
		return err
	}

	e.tproxy = tp
	e.interceptor = i
	go tp.Accept()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if err := i.Start(); err != nil {
			log.Printf("[WinDivert] runtime stopped: %v", err)
		}
	}()

	log.Printf("[Engine] ready: upstream=%s tproxy=%d whitelist=%v", proxyAddr, e.cfg.System.TProxyPort, e.cfg.ProcessWhitelist)
	return nil
}

// commitConfig 在 cfgMu 写锁内调用。先保存再发布，写入失败时运行中的配置保持不变。
func (e *Engine) commitConfig(next *config.Config, path string) error {
	if path != "" {
		if err := next.Save(path); err != nil {
			return err
		}
	}
	e.cfg = next
	return nil
}

// UpdateSettings 一次保存整张表单。未提交的选项和已有的上游凭据保持原值。
func (e *Engine) UpdateSettings(upstream *config.Server, bufferSize *int, path string) error {
	var filterIP string
	if upstream != nil && e.interceptor != nil {
		filterIP = proxyFilterIP(upstream.Address)
	}

	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	next := *e.cfg
	if upstream != nil {
		next.Outbounds.Servers = slices.Clone(next.Outbounds.Servers)
		if len(next.Outbounds.Servers) == 0 {
			next.Outbounds.Servers = []config.Server{{Tag: "proxy"}}
		}
		s := &next.Outbounds.Servers[0]
		s.Type, s.Address, s.Port = upstream.Type, upstream.Address, upstream.Port
	}
	if bufferSize != nil {
		next.Performance.BufferSize = config.ClampBufferSize(*bufferSize)
	}
	if err := e.commitConfig(&next, path); err != nil {
		return err
	}

	if upstream != nil {
		s := next.Outbounds.Servers[0]
		if e.tproxy != nil {
			addr := net.JoinHostPort(s.Address, strconv.Itoa(s.Port))
			e.tproxy.UpdateUpstream(s.Type, addr, s.Username, s.Password)
		}
		if e.interceptor != nil {
			e.interceptor.SetProxyAddr(filterIP, uint16(s.Port))
		}
	}
	if bufferSize != nil && e.tproxy != nil {
		e.tproxy.UpdatePerformance(next.Performance)
	}
	return nil
}

// normalizeWhitelist 清洗白名单：去空白、转小写、去重（保持首次出现的顺序）。
func normalizeWhitelist(list []string) []string {
	clean := make([]string, 0, len(list))
	seen := map[string]struct{}{}
	for _, n := range list {
		n = strings.TrimSpace(strings.ToLower(n))
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		clean = append(clean, n)
	}
	return clean
}

// 同一把锁覆盖读、修改、保存和下发，防止并发请求覆盖彼此的改动。
func (e *Engine) ChangeProcess(name string, add bool, path string) ([]string, error) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	next := *e.cfg
	list := normalizeWhitelist(next.ProcessWhitelist)
	name = strings.ToLower(strings.TrimSpace(name))
	if add {
		if name != "" && !slices.Contains(list, name) {
			list = append(list, name)
		}
	} else if index := slices.Index(list, name); index >= 0 {
		list = slices.Delete(list, index, index+1)
	}
	next.ProcessWhitelist = list
	if err := e.commitConfig(&next, path); err != nil {
		return nil, err
	}
	if e.interceptor != nil {
		e.interceptor.SetWhitelist(list)
	}
	return slices.Clone(list), nil
}

func (e *Engine) GetProcessWhitelist() []string {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return slices.Clone(e.cfg.ProcessWhitelist)
}

func (e *Engine) GetProcessStatuses() []ProcessStatus {
	if e.interceptor == nil {
		return []ProcessStatus{}
	}
	return e.interceptor.processStatuses(e.interceptor.resolver.Snapshot())
}

// InterceptorState 返回拦截器真实运行状态：stopped / running / error，
// 以及错误详情。/api/status 用它避免"界面显示运行中但拦截其实没生效"。
func (e *Engine) InterceptorState() (string, string) {
	if e.interceptor == nil {
		return "stopped", "拦截器未启动"
	}
	return e.interceptor.State()
}

func (e *Engine) GetConfig() *config.Config {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	clone := *e.cfg
	clone.Outbounds.Servers = slices.Clone(e.cfg.Outbounds.Servers)
	clone.ProcessWhitelist = slices.Clone(e.cfg.ProcessWhitelist)
	return &clone
}

func (e *Engine) Stop() {
	if e.interceptor != nil {
		e.interceptor.Close()
	}
	e.wg.Wait()
	if e.tproxy != nil {
		_ = e.tproxy.Close()
	}
	if e.tracker != nil {
		e.tracker.Close()
	}
	CleanUpOnShutdown()
}

func parseAddr(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("invalid port: %s", port)
	}
	return host, p, nil
}

func proxyFilterIP(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
		return ip.To4().String()
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && !v4.IsLoopback() {
			return v4.String()
		}
	}
	return ""
}
