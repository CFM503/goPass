package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/CFM503/goPass/internal/config"
	"github.com/CFM503/goPass/internal/engine"
)

func setupTestEngine(t *testing.T) (*engine.Engine, *Server) {
	t.Helper()
	cfg := config.DefaultConfig()
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	// 用临时目录，避免测试把 config.json 写进仓库
	return eng, &Server{engine: eng, configPath: filepath.Join(t.TempDir(), "config.json")}
}

func TestAPIPerformanceEndpoint(t *testing.T) {
	_, s := setupTestEngine(t)

	req := httptest.NewRequest(http.MethodGet, "/api/performance", nil)
	w := httptest.NewRecorder()
	s.handlePerformance(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/performance status=%d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/performance", bytes.NewBufferString(`{"buffer_size":2097152,"tcp_nodelay":true,"tcp_keep_alive":true,"keep_alive_period":15,"tcp_linger":-1}`))
	w = httptest.NewRecorder()
	s.handlePerformance(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/performance status=%d", w.Code)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if int(resp["buffer_size"].(float64)) != 1024*1024 {
		t.Fatalf("buffer should be capped at 1MB, got %v", resp["buffer_size"])
	}
}

func TestStatusReportsInterceptorState(t *testing.T) {
	eng, s := setupTestEngine(t)
	if st, _ := eng.InterceptorState(); st != "stopped" {
		t.Fatalf("engine not started should be stopped, got %q", st)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	w := httptest.NewRecorder()
	s.handleStatus(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["interceptor"] != "stopped" {
		t.Fatalf("interceptor=%v, want stopped", resp["interceptor"])
	}
	if _, ok := resp["interceptor_msg"]; !ok {
		t.Fatal("interceptor_msg missing from /api/status")
	}
	if resp["status"] != "running" {
		t.Fatalf("status=%v", resp["status"])
	}
}

func TestConsoleServesOnlyPublicAssets(t *testing.T) {
	srv, err := StartServer("127.0.0.1:0", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for path, want := range map[string]int{
		"/": 200, "/js/app.js": 200, "/css/style.css": 200,
		"/api/rules": 404, "/embed.go": 404, "/ui_guard_test.go": 404,
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "127.0.0.1:8080"
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("GET %s status=%d, want %d", path, w.Code, want)
		}
	}
}

// B5 回归：并发 POST 白名单不能丢变更。
//
// 处理器此前是"先 GetProcessWhitelist 拷一份 → 就地改 → 写回整份列表"：两个并发
// 请求会基于同一份快照各改各的，后写者整份覆盖先写者，先到的那次增删静默消失。
// 把读-改-写收进引擎的一把锁之后，N 个并发增删必须留下 N 条。
func TestConcurrentWhitelistEditsAreNotLost(t *testing.T) {
	_, s := setupTestEngine(t)

	const n = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // 让 n 个请求尽量同时进入处理器，制造真实的读-改-写交叠
			body := bytes.NewBufferString(fmt.Sprintf(`{"process":"proc%02d.exe"}`, i))
			req := httptest.NewRequest(http.MethodPost, "/api/process-whitelist", body)
			w := httptest.NewRecorder()
			s.handleProcessWhitelist(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("POST #%d status=%d", i, w.Code)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	got := s.engine.GetProcessWhitelist()
	if len(got) != n {
		t.Fatalf("whitelist kept %d of %d concurrent additions: %v", len(got), n, got)
	}
	seen := map[string]bool{}
	for _, p := range got {
		seen[p] = true
	}
	for i := 0; i < n; i++ {
		if want := fmt.Sprintf("proc%02d.exe", i); !seen[want] {
			t.Fatalf("lost update: %s missing from %v", want, got)
		}
	}
}

func TestDeleteWhitelistDoesNotAddFirstAndReturnsSaveErrors(t *testing.T) {
	_, s := setupTestEngine(t)

	// 删除不存在的条目应保持白名单为空且只落盘一次。
	req := httptest.NewRequest(http.MethodDelete, "/api/process-whitelist", bytes.NewBufferString(`{"process":"nope.exe"}`))
	w := httptest.NewRecorder()
	s.handleProcessWhitelist(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE status=%d, want 200", w.Code)
	}
	if got := s.engine.GetProcessWhitelist(); len(got) != 0 {
		t.Fatalf("whitelist after DELETE=%v, want empty", got)
	}

	// 保存路径不可写时，上游和白名单必须返回 500，且内存中的设置不变。
	before := s.engine.GetConfig()
	s.configPath = filepath.Join(t.TempDir(), "missing-dir", "config.json")
	reqUp := httptest.NewRequest(http.MethodPost, "/api/upstream", bytes.NewBufferString(`{"type":"socks5","address":"127.0.0.1","port":1080,"buffer_size":131072}`))
	wUp := httptest.NewRecorder()
	s.handleUpstream(wUp, reqUp)
	if wUp.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/upstream with unwritable path=%d, want 500", wUp.Code)
	}

	reqWl := httptest.NewRequest(http.MethodPost, "/api/process-whitelist", bytes.NewBufferString(`{"process":"chrome.exe"}`))
	wWl := httptest.NewRecorder()
	s.handleProcessWhitelist(wWl, reqWl)
	if wWl.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/process-whitelist with unwritable path=%d, want 500", wWl.Code)
	}
	if !reflect.DeepEqual(before, s.engine.GetConfig()) {
		t.Fatal("failed write changed live configuration")
	}
}

func TestSettingsSaveTogetherAndPreserveCredentials(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Outbounds.Servers[0].Username = "example-user"
	cfg.Outbounds.Servers[0].Password = "example-password"
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := Server{engine: eng, configPath: filepath.Join(t.TempDir(), "config.json")}
	upstream := func(method, body string, want int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleUpstream(w, httptest.NewRequest(method, "/api/upstream", bytes.NewBufferString(body)))
		if w.Code != want {
			t.Fatalf("upstream status=%d, want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	upstream(http.MethodPost, `{"type":"http","address":"::1","port":8081,"buffer_size":99000}`, 200)
	saved, err := config.Load(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	server := saved.Outbounds.Servers[0]
	if server.Type != "http" || server.Address != "::1" || server.Port != 8081 ||
		server.Username != "example-user" || server.Password != "example-password" ||
		saved.Performance.BufferSize != 99000 || !reflect.DeepEqual(saved, eng.GetConfig()) {
		t.Fatal("settings did not round-trip")
	}
	body := upstream(http.MethodGet, "", 200)
	if bytes.Contains(body, []byte("example-")) || !bytes.Contains(body, []byte(`"buffer_size":99000`)) {
		t.Fatal("unexpected public settings")
	}
	upstream(http.MethodPost, `{"type":"http","address":"127.0.0.1:8080","port":8081}`, 400)
	upstream(http.MethodPost, `{"type":"socks5","address":"localhost","port":1080}`, 200)
	if eng.GetConfig().Performance.BufferSize != 99000 {
		t.Fatal("upstream-only request overwrote existing buffer size")
	}
}
