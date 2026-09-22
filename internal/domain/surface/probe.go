package surface

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Response 一次探测的结构化响应（供给面探测专用）
type Response struct {
	URL           string
	FinalURL      string
	StatusCode    int
	ContentLength int64
	ContentType   string
	Headers       http.Header
	Body          []byte // 已按 MaxBodyBytes 截断
	ResponseTime  time.Duration
	RedirectChain []string
}

// Prober 供给面 HTTP 探测器。与 model.Scanner 解耦：
// 供给面发现需要完整响应体（做正则/解析），且请求量小（百级），用标准库即可。
type Prober struct {
	Client      *http.Client
	MaxBodySize int64
	UserAgent   string
}

// NewProber 创建探测器。proxyURL 为空则直连。
func NewProber(timeout time.Duration, proxyURL string) (*Prober, error) {
	transport := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		TLSHandshakeTimeout: timeout,
	}
	if proxyURL != "" {
		pu, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(pu)
	}
	return &Prober{
		Client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		MaxBodySize: 4 << 20, // 4MB
		UserAgent:   "Mozilla/5.0 (compatible; exposur/2.0)",
	}, nil
}

// Get 探测一个 URL，自动跟随重定向并记录链路
func (p *Prober) Get(rawURL string) (*Response, error) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Accept", "*/*")

	// 逐请求客户端，便于捕获重定向链
	var chain []string
	client := &http.Client{
		Timeout:   p.Client.Timeout,
		Transport: p.Client.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			chain = append(chain, req.URL.String())
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, p.MaxBodySize))
	if err != nil {
		if len(body) == 0 {
			return nil, err
		}
	}

	r := &Response{
		URL:           rawURL,
		FinalURL:      resp.Request.URL.String(),
		StatusCode:    resp.StatusCode,
		ContentLength: int64(len(body)),
		ContentType:   resp.Header.Get("Content-Type"),
		Headers:       resp.Header,
		Body:          body,
		ResponseTime:  time.Since(start),
		RedirectChain: chain,
	}
	return r, nil
}

// Post 发送 POST 请求（GraphQL 等场景）
func (p *Prober) Post(rawURL, body string) ([]byte, error) {
	req, err := http.NewRequest("POST", rawURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, p.MaxBodySize))
}

// GetNoRedirect 探测且不跟随重定向（用于观察 30x 目标）
func (p *Prober) GetNoRedirect(rawURL string) (*Response, error) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", p.UserAgent)

	client := &http.Client{
		Timeout:   p.Client.Timeout,
		Transport: p.Client.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, p.MaxBodySize))

	return &Response{
		URL:           rawURL,
		StatusCode:    resp.StatusCode,
		ContentLength: int64(len(body)),
		ContentType:   resp.Header.Get("Content-Type"),
		Headers:       resp.Header,
		Body:          body,
		ResponseTime:  time.Since(start),
	}, nil
}
