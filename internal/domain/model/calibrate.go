package model

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/YIbaikaishui/exposur/internal/pkg/utils"
	"github.com/valyala/fasthttp"
)

// Calibration 结果：对目标执行校准探测后的结论
type Calibration struct {
	// Wildcard 为 true 表示任意不存在路径都会返回非 404 响应（如 SPA 兜底、通配 200）
	Wildcard bool
	// InvalidSignatures 是探测出的无效响应签名，扫描时应过滤掉与之匹配的结果
	InvalidSignatures []InvalidSignature
	// Probes 记录每次探测的原始响应，便于调试与 verbose 输出
	Probes []ProbeResult
}

// InvalidSignature 描述一类“无效响应”的指纹
type InvalidSignature struct {
	StatusCode    int
	ContentLength int
	BodyHash      string
}

// ProbeResult 单次校准探测的响应记录
type ProbeResult struct {
	Path          string
	StatusCode    int
	ContentLength int
	BodyHash      string
	RedirectTo    string
}

// CalibOpt 校准行为配置
type CalibOpt func(*calibrationConfig)

type calibrationConfig struct {
	probes    int
	timeout   time.Duration
	userAgent string
}

// WithCalibrationProbes 设置校准探测次数（默认 6）
func WithCalibrationProbes(n int) CalibOpt {
	return func(c *calibrationConfig) {
		if n > 0 {
			c.probes = n
		}
	}
}

// WithCalibrationTimeout 设置校准请求超时
func WithCalibrationTimeout(d time.Duration) CalibOpt {
	return func(c *calibrationConfig) {
		c.timeout = d
	}
}

// WithCalibrationUserAgent 设置校准请求使用的 User-Agent
func WithCalibrationUserAgent(ua string) CalibOpt {
	return func(c *calibrationConfig) {
		if ua != "" {
			c.userAgent = ua
		}
	}
}

// Calibrate 对目标发送若干随机路径请求，识别无效响应签名与 wildcard 行为。
// 随机路径为 16 位十六进制字符串，正常业务几乎不可能命中。
func Calibrate(target string, opts ...CalibOpt) (*Calibration, error) {
	cfg := &calibrationConfig{probes: 6, timeout: 5 * time.Second}
	for _, opt := range opts {
		opt(cfg)
	}

	base, err := normalizeTarget(target)
	if err != nil {
		return nil, err
	}

	client := &fasthttp.Client{
		ReadTimeout:              cfg.timeout,
		WriteTimeout:             cfg.timeout,
		MaxConnsPerHost:          8,
		NoDefaultUserAgentHeader: true,
		DisablePathNormalizing:   true,
	}

	cal := &Calibration{}
	seen := make(map[InvalidSignature]bool)

	for i := 0; i < cfg.probes; i++ {
		path := "/" + randomHex(8)
		body, code, err := probeOnce(client, base+path, cfg.userAgent, cfg.timeout)
		if err != nil {
			continue
		}

		hash := utils.HashMD5(body)
		probe := ProbeResult{
			Path:          path,
			StatusCode:    code,
			ContentLength: len(body),
			BodyHash:      hash,
		}

		sig := InvalidSignature{StatusCode: code, ContentLength: len(body), BodyHash: hash}
		if !seen[sig] {
			seen[sig] = true
			cal.InvalidSignatures = append(cal.InvalidSignatures, sig)
		}
		cal.Probes = append(cal.Probes, probe)

		// 随机路径返回 2xx/3xx/403 说明服务端对不存在资源也会给出“看起来有效”的响应
		if code == 200 || code == 403 || (code >= 300 && code < 400) {
			cal.Wildcard = true
		}
	}

	if len(cal.Probes) == 0 {
		return nil, fmt.Errorf("校准失败：所有探测请求均未成功（目标可能不可达）")
	}
	return cal, nil
}

// probeOnce 发送单个探测请求，返回响应体与状态码
func probeOnce(client *fasthttp.Client, fullURL, userAgent string, timeout time.Duration) ([]byte, int, error) {
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(fullURL)
	req.Header.SetMethod("GET")
	if userAgent != "" {
		req.Header.SetUserAgent(userAgent)
	}

	if err := client.DoTimeout(req, resp, timeout); err != nil {
		return nil, 0, err
	}
	body := make([]byte, len(resp.Body()))
	copy(body, resp.Body())
	return body, resp.StatusCode(), nil
}

// IsSoft404 判断一次探测响应是否构成软 404（200 但内容形如错误页）
func IsSoft404(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, marker := range []string{"not found", "404", "页面不存在", "页面未找到", "访问的页面不存在"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func normalizeTarget(target string) (string, error) {
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("无效的目标 URL: %s", target)
	}
	return strings.TrimRight(target, "/"), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败时退回时间戳，保证函数不 panic
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
