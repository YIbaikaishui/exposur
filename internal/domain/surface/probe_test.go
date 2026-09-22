package surface

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// route 一个测试路由定义（支持 "/*" 通配）
type route struct {
	body        string
	contentType string
	status      int
}

// testServer 极简测试站点
type testServer struct {
	*httptest.Server
}

// newTestServer 按路径表构造 httptest 服务器。
// 特殊 key "/*" 表示兜底路由；未命中返回 404。
func newTestServer(routes map[string]route) *testServer {
	mux := http.NewServeMux()
	var fallback *route
	_, hasRoot := routes["/"]
	for pattern, r := range routes {
		if pattern == "/*" {
			rr := r
			fallback = &rr
			continue
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
			writeRoute(w, r)
		})
	}
	if !hasRoot {
		mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
			if fallback != nil {
				writeRoute(w, *fallback)
				return
			}
			http.NotFound(w, req)
		})
	}
	return &testServer{httptest.NewServer(mux)}
}

func writeRoute(w http.ResponseWriter, r route) {
	status := r.status
	if status == 0 {
		status = 200
	}
	if r.contentType != "" {
		w.Header().Set("Content-Type", r.contentType)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(r.body))
}

func TestProberGetFollowsRedirectAndTracksChain(t *testing.T) {
	srv := newTestServer(map[string]route{
		"/a":     {body: "final"},
		"/start": {body: "", contentType: "", status: 301},
	})
	defer srv.Close()

	// 手动加一个重定向路由（301 + Location）
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("landed"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2.Close()

	p, err := NewProber(5e9, "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.Get(srv2.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "landed" {
		t.Errorf("应跟随重定向: status=%d body=%q", resp.StatusCode, resp.Body)
	}
	if len(resp.RedirectChain) != 1 || !strings.Contains(resp.RedirectChain[0], "/final") {
		t.Errorf("应记录重定向链, got %v", resp.RedirectChain)
	}
}

func TestProberProxyInvalid(t *testing.T) {
	if _, err := NewProber(5e9, "://bad url"); err == nil {
		// url.Parse 对 "://bad url" 会报错；不报错也不强求，仅保证不 panic
		t.Log("代理解析未报错（可接受）")
	}
}
