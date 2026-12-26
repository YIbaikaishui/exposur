package model

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/YIbaikaishui/exposur/internal/pkg/utils"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// ProgressOut 扫描进度的输出目标（默认 stdout；JSON 模式下可切换为 stderr）
var ProgressOut io.Writer = os.Stdout

// maxJSBodyLen 结果中保留的 JS 正文预览长度
const maxJSBodyLen = 1024

// maxJSDerivedTasks JS 接口派生扫描任务的上限，防止异常 JS 文件导致扫描量爆炸
const maxJSDerivedTasks = 2000

// fileExtRe 匹配形如 ".php" ".html" 的文件扩展名
var fileExtRe = regexp.MustCompile(`\.[a-zA-Z0-9]{1,10}$`)

type Scanner struct {
	Target            string
	Wordlist          []string
	Concurrency       int
	Timeout           time.Duration
	Client            *fasthttp.Client
	RateLimit         *RateLimiter
	Results           []Result
	mu                sync.Mutex
	StatusCodes       map[int]bool
	ExcludeStatus     map[int]bool
	ExcludeSize       int
	Retries           int
	Delay             time.Duration
	AIEnabled         bool
	AIModel           string
	AIEndpoint        string
	Mode              string
	TechDetect        string
	InvalidSignatures []InvalidSignature
	UserAgents        []string
	// 以下为 v2 新增能力
	MaxDepth   int      // 目录递归深度，0 表示只扫根（默认 2）
	JSAnalysis bool     // 是否从 JS 文件中提取接口并回灌扫描（默认 true）
	Extensions []string // 扩展名列表，如 ["php","bak","zip"]
	ProxyURL   string   // 代理地址，如 http://127.0.0.1:8080 或 socks5://127.0.0.1:1080

	fullWords []string // fullWordlist 的缓存，扫描启动时计算
}

// scanTask 描述一次待执行的请求任务
type scanTask struct {
	url       string // 完整 URL
	depth     int    // 所在目录层级（根为 0）
	noRecurse bool   // 禁止对该任务结果再做目录递归（JS 接口任务默认允许，见 StartWithCallback）
}

// scanTaskResult 一次请求的产物
type scanTaskResult struct {
	result *Result
	body   []byte // 仅在需要做 JS 分析时返回响应体
}

type RateLimiter struct {
	Rate   int
	Per    time.Duration
	tokens chan struct{}
	stop   chan struct{}
}

func NewRateLimiter(rate int, per time.Duration) *RateLimiter {
	rl := &RateLimiter{
		Rate:   rate,
		Per:    per,
		tokens: make(chan struct{}, rate),
		stop:   make(chan struct{}),
	}

	for i := 0; i < rate; i++ {
		rl.tokens <- struct{}{}
	}

	go func() {
		ticker := time.NewTicker(per / time.Duration(rate))
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				select {
				case rl.tokens <- struct{}{}:
				default:
				}

			case <-rl.stop:
				return
			}

		}
	}()

	return rl
}

func (rl *RateLimiter) Take() {
	<-rl.tokens
}

func (rl *RateLimiter) Stop() {
	close(rl.stop)
}

func NewScanner(target string, options ...func(*Scanner)) *Scanner {
	_, err := url.Parse(target)
	if err != nil {
		panic(fmt.Sprintf("无效的目标URL: %s", err))
	}

	s := &Scanner{
		Target:      target,
		Concurrency: 50,
		Timeout:     5 * time.Second,
		Client: &fasthttp.Client{
			MaxConnsPerHost: 1000,
			ReadTimeout:     5 * time.Second,
			WriteTimeout:    5 * time.Second,
		},
		StatusCodes:   map[int]bool{200: true, 403: true, 500: true},
		ExcludeStatus: map[int]bool{404: true},
		Retries:       1,
		Mode:          "fast",
		TechDetect:    "quick",
		MaxDepth:      2,
		JSAnalysis:    true,
		UserAgents:    loadUserAgents(utils.AbsPath("data/user-agents.txt")),
	}

	for _, option := range options {
		option(s)
	}
	return s
}

func loadUserAgents(path string) []string {
	lines, err := utils.ReadLines(path)
	if err != nil {
		// Fallback to a default user agent if the file cannot be read
		return []string{"Mozilla/5.0 (compatible; DirAiScan/1.0)"}
	}
	return lines
}

func WithConcurrency(n int) func(*Scanner) {
	return func(s *Scanner) {
		s.Concurrency = n
	}
}

func WithTimeout(d time.Duration) func(*Scanner) {
	return func(s *Scanner) {
		s.Timeout = d
		s.Client.ReadTimeout = d
		s.Client.WriteTimeout = d
	}
}

func WithWordlist(wordlist []string) func(*Scanner) {
	return func(s *Scanner) {
		s.Wordlist = wordlist
	}
}

func WithRateLimit(rate int, per time.Duration) func(*Scanner) {
	return func(s *Scanner) {
		s.RateLimit = NewRateLimiter(rate, per)
	}
}

func WithStatusCodes(codes []int) func(*Scanner) {
	return func(s *Scanner) {
		s.StatusCodes = make(map[int]bool)
		for _, code := range codes {
			s.StatusCodes[code] = true
		}
	}
}

func WithExcludeStatus(codes []int) func(*Scanner) {
	return func(s *Scanner) {
		s.ExcludeStatus = make(map[int]bool)
		for _, code := range codes {
			s.ExcludeStatus[code] = true
		}
	}
}

func WithAI(enabled bool, model, endpoint string) func(*Scanner) {
	return func(s *Scanner) {
		s.AIEnabled = enabled
		s.AIModel = model
		s.AIEndpoint = endpoint
	}
}

func WithExcludeSize(size int) func(*Scanner) {
	return func(s *Scanner) {
		s.ExcludeSize = size
	}
}

// WithRetries 设置网络错误时的重试次数
func WithRetries(retries int) func(*Scanner) {
	return func(s *Scanner) {
		if retries >= 0 {
			s.Retries = retries
		}
	}
}

// WithDelay 设置相邻请求间的固定延迟
func WithDelay(delay time.Duration) func(*Scanner) {
	return func(s *Scanner) {
		s.Delay = delay
	}
}

func WithMode(mode string) func(*Scanner) {
	return func(s *Scanner) {
		s.Mode = mode
	}
}

func WithTechDetect(techDetect string) func(*Scanner) {
	return func(s *Scanner) {
		s.TechDetect = techDetect
	}
}

func WithUserAgents(userAgents []string) func(*Scanner) {
	return func(s *Scanner) {
		s.UserAgents = userAgents
	}
}

func WithInvalidSignatures(signatures []InvalidSignature) func(*Scanner) {
	return func(s *Scanner) {
		s.InvalidSignatures = signatures
	}
}

// WithMaxDepth 设置目录递归深度（0 = 只扫根目录）
func WithMaxDepth(depth int) func(*Scanner) {
	return func(s *Scanner) {
		if depth >= 0 {
			s.MaxDepth = depth
		}
	}
}

// WithExtensions 设置扩展名列表（会为基础字典生成 路径.扩展名 变体）
func WithExtensions(exts []string) func(*Scanner) {
	return func(s *Scanner) {
		s.Extensions = exts
	}
}

// WithJSAnalysis 是否启用 JS 接口提取回灌
func WithJSAnalysis(enabled bool) func(*Scanner) {
	return func(s *Scanner) {
		s.JSAnalysis = enabled
	}
}

// WithProxy 设置 HTTP/SOCKS5 代理
func WithProxy(proxyURL string) func(*Scanner) {
	return func(s *Scanner) {
		s.ProxyURL = proxyURL
	}
}

// ResultCallback 实时处理扫描结果的回调
type ResultCallback func(result Result)

// Start 开始扫描并返回所有结果
func (s *Scanner) Start() []Result {
	return s.StartWithCallback(nil)
}

// StartWithCallback 开始扫描。
// 扫描过程是一个动态工作队列：
//  1. 初始字典生成根目录任务
//  2. 发现目录资源时入队递归子任务（受 MaxDepth 限制）
//  3. 发现 JS 文件时提取接口路径并作为新任务入队
func (s *Scanner) StartWithCallback(callback ResultCallback) []Result {
	if len(s.Wordlist) == 0 {
		return nil
	}
	s.init()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := rootURL(s.Target)
	words := s.fullWordlist()
	s.fullWords = words

	visited := make(map[string]bool, len(words))
	var pending []scanTask
	// 初始字典生成根目录任务时同样去除前导斜杠拼接，保证 URL 干净
	for _, w := range words {
		u := joinPath(root, w)
		if visited[u] {
			continue
		}
		visited[u] = true
		pending = append(pending, scanTask{url: u, depth: 0})
	}
	queued := len(pending)
	completed := 0
	requests := 0

	taskCh := make(chan scanTask, s.Concurrency*2+16)
	resultCh := make(chan Result, s.Concurrency*4+16)

	var mu sync.Mutex
	var wg sync.WaitGroup

	// worker 池：执行请求，根据结果派生后续任务
	for i := 0; i < s.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				out := s.scanTaskWithRetry(ctx, task)

				var follow []scanTask
				mu.Lock()
				requests++
				if out.result != nil {
					follow = s.deriveTasks(ctx, task, out, visited)
					pending = append(pending, follow...)
					queued += len(follow)
				}
				completed++
				mu.Unlock()

				if out.result == nil {
					continue
				}
				if callback != nil {
					callback(*out.result)
				}
				select {
				case resultCh <- *out.result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// 分发器：把 pending 任务推入任务通道，全部完成后关闭
	dispatcherDone := make(chan struct{})
	go func() {
		defer close(dispatcherDone)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			mu.Lock()
			for len(taskCh) < cap(taskCh) && len(pending) > 0 {
				taskCh <- pending[0]
				pending = pending[1:]
			}
			finished := completed >= queued && len(pending) == 0
			mu.Unlock()

			if finished {
				close(taskCh)
				return
			}
			<-ticker.C
		}
	}()

	// 进度显示
	progressDone := make(chan struct{})
	go func() {
		defer close(progressDone)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				mu.Lock()
				done, total, sent := completed, queued, requests
				mu.Unlock()
				if total == 0 {
					continue
				}
				percent := float64(done) / float64(total) * 100
				if percent > 100 {
					percent = 100
				}
				fmt.Fprintf(ProgressOut, "\r[进度] %6.2f%% (%d/%d 路径, 已发送 %d 请求)    ", percent, done, total, sent)
			case <-dispatcherDone:
				return
			}
		}
	}()

	// 结果收集
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for result := range resultCh {
		s.mu.Lock()
		s.Results = append(s.Results, result)
		s.mu.Unlock()
	}

	<-dispatcherDone
	<-progressDone
	fmt.Fprint(ProgressOut, "\r                                        \r")

	if s.RateLimit != nil {
		s.RateLimit.Stop()
	}
	return s.Results
}

// init 在扫描开始前完成默认值与代理注入
func (s *Scanner) init() {
	if s.Client == nil {
		s.Client = &fasthttp.Client{MaxConnsPerHost: 1000}
	}
	if s.Client.ReadTimeout <= 0 {
		s.Client.ReadTimeout = s.Timeout
	}
	if s.Client.WriteTimeout <= 0 {
		s.Client.WriteTimeout = s.Timeout
	}
	if s.Retries < 0 {
		s.Retries = 0
	}
	if s.MaxDepth < 0 {
		s.MaxDepth = 0
	}

	if s.ProxyURL != "" {
		dial, err := newProxyDialer(s.ProxyURL, s.Timeout)
		if err != nil {
			utils.Error("代理配置无效，将直连目标",
				zap.String("proxy", s.ProxyURL),
				zap.String("error", err.Error()),
			)
		} else if dial != nil {
			s.Client.Dial = dial
		}
	}
}

// fullWordlist 返回参与扫描的完整词表：基础词 + 扩展名变体
func (s *Scanner) fullWordlist() []string {
	if len(s.Extensions) == 0 {
		return s.Wordlist
	}
	out := make([]string, 0, len(s.Wordlist)*(len(s.Extensions)+1))
	seen := make(map[string]bool, cap(out))
	add := func(w string) {
		if seen[w] {
			return
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, w := range s.Wordlist {
		add(w)
		if fileExtRe.MatchString(w) {
			continue // 已有扩展名的词不再追加变体
		}
		for _, ext := range s.Extensions {
			add(w + "." + strings.TrimPrefix(ext, "."))
		}
	}
	return out
}

// deriveTasks 根据一次扫描结果派生后续任务（目录递归 / JS 接口回灌）
func (s *Scanner) deriveTasks(ctx context.Context, task scanTask, out scanTaskResult, visited map[string]bool) []scanTask {
	result := out.result
	var follow []scanTask

	// JS 接口回灌：从响应体提取路径，入队新任务
	if s.JSAnalysis && len(out.body) > 0 && IsJSContent(result.Headers["Content-Type"], result.URL) {
		host := hostnameOf(result.URL)
		endpoints := ExtractJSEndpoints(out.body, host)
		root := rootURL(result.URL)
		for _, ep := range endpoints {
			if len(follow) >= maxJSDerivedTasks {
				utils.Warn("JS 接口提取数量达到上限，剩余接口已忽略", zap.String("url", result.URL))
				break
			}
			if len(follow) >= maxJSDerivedTasks {
				break
			}
			u := joinPath(root, ep)
			if visited[u] {
				continue
			}
			visited[u] = true
			follow = append(follow, scanTask{url: u, depth: task.depth})
		}
		if len(endpoints) >= maxJSDerivedTasks {
			utils.Warn("JS 接口提取数量达到上限，剩余接口已忽略", zap.String("url", result.URL))
		}
	}

	// 目录递归：发现目录资源后入队子目录扫描
	if !task.noRecurse && task.depth < s.MaxDepth && looksLikeDirectory(task.url, result) {
		base := ensureTrailingSlash(task.url)
		for _, w := range s.fullWords {
			if len(follow) >= maxJSDerivedTasks {
				break
			}
			u := joinPath(base, w)
			if visited[u] {
				continue
			}
			visited[u] = true
			follow = append(follow, scanTask{url: u, depth: task.depth + 1})
		}
	}

	return follow
}

// scanTaskWithRetry 执行单个任务，网络错误时按 Retries 重试
func (s *Scanner) scanTaskWithRetry(ctx context.Context, task scanTask) scanTaskResult {
	var lastErr error
	for attempt := 0; attempt <= s.Retries; attempt++ {
		if ctx.Err() != nil {
			return scanTaskResult{}
		}
		if s.RateLimit != nil {
			s.RateLimit.Take()
		}
		if s.Delay > 0 {
			time.Sleep(s.Delay)
		}

		out, err := s.doRequest(task.url)
		if err == nil {
			return out
		}
		lastErr = err
		if attempt < s.Retries {
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
		}
	}
	_ = lastErr // 网络错误不进入结果集，避免噪音
	return scanTaskResult{}
}

// doRequest 发送一次 GET 请求并按过滤规则判定是否为有效结果
func (s *Scanner) doRequest(fullURL string) (scanTaskResult, error) {
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(fullURL)
	req.Header.SetMethod("GET")

	if len(s.UserAgents) > 0 {
		req.Header.SetUserAgent(s.UserAgents[rand.Intn(len(s.UserAgents))])
	} else {
		req.Header.SetUserAgent("Mozilla/5.0 (compatible; DirAiScan/1.0)")
	}

	start := time.Now()
	err := s.Client.DoTimeout(req, resp, s.Timeout)
	responseTime := time.Since(start)
	if err != nil {
		return scanTaskResult{}, err
	}

	statusCode := resp.StatusCode()
	contentLength := len(resp.Body())

	if s.ExcludeStatus[statusCode] {
		return scanTaskResult{}, nil
	}
	if s.ExcludeSize > 0 && contentLength == s.ExcludeSize {
		return scanTaskResult{}, nil
	}

	bodyHash := utils.HashMD5(resp.Body())
	for _, sig := range s.InvalidSignatures {
		if sig.StatusCode == statusCode && sig.BodyHash == bodyHash {
			return scanTaskResult{}, nil
		}
	}

	if len(s.StatusCodes) > 0 && !s.StatusCodes[statusCode] {
		return scanTaskResult{}, nil
	}

	headers := make(map[string]string)
	resp.Header.VisitAll(func(key, value []byte) {
		headers[string(key)] = string(value)
	})

	var techStack []string
	if s.TechDetect != "none" {
		techStack = DetectTech(resp.Body(), headers, s.TechDetect)
	}

	result := &Result{
		URL:           fullURL,
		StatusCode:    statusCode,
		ContentLength: int64(contentLength),
		ResponseTime:  responseTime,
		Headers:       headers,
		TechStack:     techStack,
		BodyHash:      bodyHash,
	}

	out := scanTaskResult{result: result}

	// 需要 JS 分析时才保留响应体（截断，避免内存与 JSON 膨胀）
	if s.JSAnalysis && IsJSContent(headers["Content-Type"], fullURL) {
		body := make([]byte, len(resp.Body()))
		copy(body, resp.Body())
		out.body = body
		if len(body) > maxJSBodyLen {
			body = body[:maxJSBodyLen]
		}
		result.Body = string(body)
		result.JSEndpoints = ExtractJSEndpoints(out.body, hostnameOf(fullURL))
	}

	return out, nil
}

// looksLikeDirectory 判断一个命中结果是否应作为目录继续递归
func looksLikeDirectory(target string, r *Result) bool {
	if r == nil {
		return false
	}
	// 2xx/3xx 视为有效资源；401/403 说明资源被保护但大概率存在，也值得递归
	if r.StatusCode < 200 || (r.StatusCode >= 400 && r.StatusCode != 401 && r.StatusCode != 403) {
		return false
	}
	p := pathOfURL(target)
	if strings.HasSuffix(p, "/") {
		return true
	}
	return !fileExtRe.MatchString(p)
}

// rootURL 返回 scheme://host 形式的站点根
func rootURL(target string) string {
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return strings.TrimRight(target, "/")
	}
	return u.Scheme + "://" + u.Host
}

// hostnameOf 提取 URL 的 host 部分（不含端口）
func hostnameOf(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// pathOfURL 提取 URL 的路径部分（不含 scheme/host/query）
func pathOfURL(target string) string {
	if i := strings.Index(target, "://"); i >= 0 {
		target = target[i+3:]
	}
	if i := strings.Index(target, "/"); i >= 0 {
		target = target[i:]
	} else {
		return "/"
	}
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	return target
}

// joinPath 把目录 base 与词拼接为干净 URL（避免出现 // 或漏 / ）
func joinPath(base, word string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimPrefix(word, "/")
}

// ensureTrailingSlash 确保 URL 以 / 结尾
func ensureTrailingSlash(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if strings.HasSuffix(target, "/") {
		return target
	}
	return target + "/"
}

// DetectTech 识别技术栈
func DetectTech(body []byte, headers map[string]string, mode string) []string {
	var detected []string

	// 示例：通过响应头识别技术
	if server, ok := headers["Server"]; ok {
		if strings.Contains(server, "nginx") {
			detected = append(detected, "Nginx")
		} else if strings.Contains(server, "Apache") {
			detected = append(detected, "Apache")
		}
	}

	// 示例：通过响应体识别技术
	if strings.Contains(string(body), "WordPress") {
		detected = append(detected, "WordPress")
	}

	// 根据模式进行更深入的检测
	if mode == "full" {
		// 这里可以添加更复杂的正则表达式匹配、指纹识别等
		// 例如，检查特定的JS文件、HTML注释、Meta标签等
		if strings.Contains(string(body), "React") {
			detected = append(detected, "React")
		}

		if strings.Contains(string(body), "Vue") {
			detected = append(detected, "Vue.js")
		}
	}

	return detected
}
