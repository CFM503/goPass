package api

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/CFM503/goPass/internal/config"
	"github.com/CFM503/goPass/internal/engine"
	"github.com/CFM503/goPass/internal/version"
	"github.com/CFM503/goPass/web"
)

// Server 的 configPath 必须与启动时 -config 指定的文件一致，
// 否则 UI 保存会写到另一个文件，下次启动配置回滚。
type Server struct {
	engine     *engine.Engine
	configPath string
}

// guard 把 /api/* 限制为本地、同源调用：
//   - Origin 存在时必须与 Host 同源 → 阻断网页 CSRF（跨源 POST 改上游/白名单）；
//   - Host 必须是回环地址（或与监听地址一致）→ 阻断 DNS Rebinding 读取状态。
// 静态资源（/、/css、/js）不经过校验，本机 UI 行为不变。
func guard(listenAddr string, next http.Handler) http.Handler {
	listenHost := ""
	if h, _, err := net.SplitHostPort(listenAddr); err == nil {
		listenHost = strings.ToLower(h)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		}
		if !allowedAPIHost(listenHost, r.Host) {
			http.Error(w, "forbidden: host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedAPIHost(listenHost, hostHeader string) bool {
	hostname := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.Trim(hostname, "[]"))
	if hostname == "" {
		return false
	}
	// 本机调用（默认场景）：127.0.0.1 / localhost / ::1
	if hostname == "localhost" {
		return true
	}
	if ip := net.ParseIP(hostname); ip != nil && ip.IsLoopback() {
		return true
	}
	// 显式绑定到某个地址时，只接受该地址本身
	if listenHost != "" && listenHost != "0.0.0.0" && listenHost != "::" {
		return strings.EqualFold(hostname, listenHost)
	}
	// 绑定通配地址（用户主动暴露到局域网）：接受 IP 字面量，拒绝域名
	// （DNS Rebinding 的 Host 永远是域名，这里被挡住）
	return net.ParseIP(hostname) != nil
}

// StartServer 先绑定端口，成功后在后台 goroutine 上服务并立即返回；
// 返回的 *http.Server 交给调用方在退出时做优雅关闭。
//
// 绑定失败仍以错误返回（端口被占用要能让调用方看清楚）；服务期间出错只记日志，
// 与旧行为一致——这是控制台，不该因为一次读写错误就带走整个代理。
//
// 直接返回 http.ListenAndServe 的话调用方拿不到 *http.Server，进程退出只能靠
// OS 兜底：正在跑的请求（比如正在写 config.json 的保存）会被拦腰截断。
func StartServer(addr string, eng *engine.Engine, configPath string) (*http.Server, error) {
	s := &Server{engine: eng, configPath: configPath}
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(web.FS))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/upstream", s.handleUpstream)
	mux.HandleFunc("/api/performance", s.handlePerformance)
	mux.HandleFunc("/api/process-whitelist", s.handleProcessWhitelist)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	// 限制入站读取时间，保存配置时不设写超时，以免成功落盘后回包被截断。
	srv := &http.Server{
		Addr:              addr,
		Handler:           guard(addr, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("API 服务器错误: %v", err)
		}
	}()
	return srv, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pid, conns := 0, 0
	statuses := []engine.ProcessStatus{}
	whitelist := []string{}
	tproxyPort, listenAddr := 0, ""
	istate, imsg := "stopped", "拦截器未启动"
	if s.engine != nil {
		if s.engine.Stats != nil {
			pid, conns = s.engine.Stats.Snapshot()
		}
		statuses = s.engine.GetProcessStatuses()
		c := s.engine.GetConfig()
		whitelist = c.ProcessWhitelist
		tproxyPort, listenAddr = c.System.TProxyPort, c.API.ListenAddr
		istate, imsg = s.engine.InterceptorState()
	}
	proxyPrograms, directPrograms, proxyConnections, directConnections := 0, 0, 0, 0
	for _, p := range statuses {
		if p.Status == "proxy" {
			proxyPrograms++
			proxyConnections += p.Connections
		} else {
			directPrograms++
			directConnections += p.Connections
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "running", "version": version.Version, "interceptor": istate, "interceptor_msg": imsg,
		"pid": pid, "connections": conns, "proxy_programs": proxyPrograms, "direct_programs": directPrograms,
		"proxy_connections": proxyConnections, "direct_connections": directConnections,
		"processes": statuses, "process_whitelist": whitelist, "tproxy_port": tproxyPort, "listen_addr": listenAddr,
	})
}

// 不将带有上游凭据的 config.Server 直接返回给浏览器。
type upstreamSettings struct {
	Type       string `json:"type"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	BufferSize *int   `json:"buffer_size,omitempty"`
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return host != "" && !strings.ContainsAny(host, ":/\\@?#[]") &&
		strings.IndexFunc(host, unicode.IsSpace) < 0 && strings.IndexFunc(host, unicode.IsControl) < 0
}

func (s *Server) handleUpstream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.engine == nil {
		http.Error(w, "engine not ready", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		c := s.engine.GetConfig()
		var x config.Server
		if len(c.Outbounds.Servers) > 0 {
			x = c.Outbounds.Servers[0]
		}
		_ = json.NewEncoder(w).Encode(upstreamSettings{Type: x.Type, Address: x.Address, Port: x.Port, BufferSize: &c.Performance.BufferSize})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req upstreamSettings
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		req.Address = strings.TrimSpace(req.Address)
		if (req.Type != "socks5" && req.Type != "http") || !validHost(req.Address) || req.Port < 1 || req.Port > 65535 {
			http.Error(w, "invalid upstream", http.StatusBadRequest)
			return
		}
		upstream := config.Server{Type: req.Type, Address: req.Address, Port: req.Port}
		if err := s.engine.UpdateSettings(&upstream, req.BufferSize, s.configPath); err != nil {
			http.Error(w, "save failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// 保留单独读写缓冲区的接口，兼容已有调用方。
func (s *Server) handlePerformance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.engine == nil {
		http.Error(w, "engine not ready", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		p := s.engine.GetConfig().Performance
		_ = json.NewEncoder(w).Encode(map[string]int{"buffer_size": config.ClampBufferSize(p.BufferSize)})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req config.PerformanceConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		size := config.ClampBufferSize(req.BufferSize)
		if err := s.engine.UpdateSettings(nil, &size, s.configPath); err != nil {
			http.Error(w, "save failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "buffer_size": size})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleProcessWhitelist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.engine == nil {
		http.Error(w, "engine not ready", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"processes": s.engine.GetProcessWhitelist()})
	case http.MethodPost, http.MethodDelete:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			Process string `json:"process"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Process) == "" {
			http.Error(w, "process is required", http.StatusBadRequest)
			return
		}
		list, err := s.engine.ChangeProcess(req.Process, r.Method == http.MethodPost, s.configPath)
		if err != nil {
			http.Error(w, "save failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "processes": list})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
