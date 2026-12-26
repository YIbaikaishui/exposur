package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/YIbaikaishui/exposur/internal/domain/model"
	"github.com/YIbaikaishui/exposur/internal/pkg/utils"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

var (
	scanTarget  string
	outputFile  string
	commonFile  string
	verboseMode bool
	stdoutJSON  bool // -o - 时结果写 stdout，其余输出走 stderr
)

// liveWriter 非结果输出的统一出口（JSON 模式下切到 stderr）
var liveWriter io.Writer = os.Stdout

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "开始扫描目标",
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		verboseMode, _ = cmd.Flags().GetBool("verbose")

		defer func() {
			if r := recover(); r != nil {
				utils.Error("RunE 函数中发生 panic", zap.Any("panic", r))
				if err == nil {
					err = fmt.Errorf("panic occurred: %v", r)
				}
			}
		}()

		// ---------- 参数读取 ----------
		concurrency, _ := cmd.Flags().GetInt("threads")
		timeout, err := parseDuration(mustGetString(cmd, "timeout"))
		if err != nil {
			utils.Error("无效的超时时间格式", zap.String("timeout", mustGetString(cmd, "timeout")), zap.Error(err))
			timeout = 5 * time.Second
		}
		statusCodes := parseIntList(mustGetString(cmd, "status-codes"))
		excludeStatus := parseIntList(mustGetString(cmd, "exclude-status"))
		excludeSize, _ := cmd.Flags().GetInt("exclude-size")
		depth, _ := cmd.Flags().GetInt("depth")
		extensions := parseExtensions(mustGetString(cmd, "extensions"))
		proxyURL, _ := cmd.Flags().GetString("proxy")
		jsAnalysis, _ := cmd.Flags().GetBool("js-analysis")
		calibrationEnabled, _ := cmd.Flags().GetBool("calibrate")
		retries, _ := cmd.Flags().GetInt("retries")
		rateLimitStr, _ := cmd.Flags().GetString("rate-limit")
		delayStr, _ := cmd.Flags().GetString("delay")
		wordlistPath, _ := cmd.Flags().GetString("wordlist")

		stdoutJSON = outputFile == "-"
		if stdoutJSON {
			liveWriter = os.Stderr
			color.Output = os.Stderr
			model.ProgressOut = os.Stderr
		}

		// ---------- 字典加载 ----------
		var paths []string
		if wordlistPath != "" {
			paths, err = loadWordlistFile(wordlistPath)
			if err != nil {
				return fmt.Errorf("读取字典文件失败: %w", err)
			}
		} else {
			paths, err = loadDataDir()
			if err != nil {
				return err
			}
		}
		if len(paths) == 0 {
			utils.Warn("未从data目录读取到任何扫描路径，将使用默认路径")
			paths = []string{"/.env", "/admin", "/login", "/robots.txt", "/sitemap.xml"}
		}

		// ---------- 目标收集：-u > -C 文件 > stdin ----------
		targetURLs, err := collectTargetsFrom(scanTarget)
		if err != nil {
			return err
		}
		if len(targetURLs) == 0 {
			return fmt.Errorf("没有找到任何扫描目标")
		}
		for i, u := range targetURLs {
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				targetURLs[i] = "http://" + u
			}
		}

		if outputFile == "" {
			outputFile = "results"
		}
		if outputFile != "-" {
			if err := os.MkdirAll(outputFile, 0755); err != nil {
				return fmt.Errorf("创建输出目录失败: %v", err)
			}
		}

		// ---------- 逐目标扫描 ----------
		allResults := make(map[string][]model.Result)
		for _, targetURL := range targetURLs {
			options := []func(*model.Scanner){
				model.WithWordlist(paths),
				model.WithConcurrency(concurrency),
				model.WithTimeout(timeout),
				model.WithMaxDepth(depth),
				model.WithExtensions(extensions),
				model.WithJSAnalysis(jsAnalysis),
				model.WithRetries(retries),
			}
			if proxyURL != "" {
				options = append(options, model.WithProxy(proxyURL))
			}
			if len(statusCodes) > 0 {
				options = append(options, model.WithStatusCodes(statusCodes))
			}
			if len(excludeStatus) > 0 {
				options = append(options, model.WithExcludeStatus(excludeStatus))
			}
			if excludeSize > 0 {
				options = append(options, model.WithExcludeSize(excludeSize))
			}

			// 校准：自动探测通配响应/软404，生成无效签名
			if calibrationEnabled {
				cal, calErr := model.Calibrate(targetURL,
					model.WithCalibrationTimeout(timeout),
				)
				if calErr != nil {
					utils.Warn("校准失败，将继续扫描（不过滤通配响应）", zap.String("target", targetURL), zap.Error(calErr))
				} else {
					printCalibration(cal)
					if len(cal.InvalidSignatures) > 0 {
						options = append(options, model.WithInvalidSignatures(cal.InvalidSignatures))
					}
				}
			}

			// 速率限制与请求延迟
			if rate, per, ok := parseRateLimit(rateLimitStr); ok {
				options = append(options, model.WithRateLimit(rate, per))
			}
			if delayStr != "" {
				if delay, derr := parseDuration(delayStr); derr == nil && delay > 0 {
					options = append(options, model.WithDelay(delay))
				} else if derr != nil {
					utils.Warn("无效的 delay 参数，已忽略", zap.String("delay", delayStr))
				}
			}

			engine := model.NewScanner(targetURL, options...)

			printScanBanner(targetURL, withExtensionsCount(paths, extensions), concurrency, timeout)
			utils.Info("开始扫描", zap.String("target", targetURL))

			var liveMutex sync.Mutex
			resultCallback := func(result model.Result) {
				liveMutex.Lock()
				defer liveMutex.Unlock()
				printSingleResult(result)
			}

			scanResults := engine.StartWithCallback(resultCallback)

			printScanSummary(scanResults, targetURL)
			printResultsByStatus(scanResults)

			if len(scanResults) > 0 {
				jsHit := 0
				for _, r := range scanResults {
					jsHit += len(r.JSEndpoints)
				}
				if jsHit > 0 {
					printJSSummary(scanResults)
				}
			}

			allResults[targetURL] = scanResults

			if outputFile == "-" {
				continue
			}
			resultFile := filepath.Join(outputFile, fmt.Sprintf("scan_results_%s.json", sanitizeTarget(targetURL)))
			resultsForJSON := scanResults
			if resultsForJSON == nil {
				resultsForJSON = []model.Result{}
			}
			data, err := json.MarshalIndent(resultsForJSON, "", "    ")
			if err != nil {
				utils.Error("序列化结果失败", zap.Error(err))
				return err
			}
			if err := os.WriteFile(resultFile, data, 0644); err != nil {
				utils.Error("保存结果失败", zap.String("file", resultFile), zap.Error(err))
				return err
			}
			utils.Info("扫描完成",
				zap.String("target", targetURL),
				zap.Int("results", len(scanResults)),
				zap.String("output", resultFile),
			)
		}

		// JSON 模式：全部结果以 JSON Lines 形式写到 stdout
		if stdoutJSON {
			for _, u := range targetURLs {
				for _, r := range allResults[u] {
					line, err := json.Marshal(r)
					if err != nil {
						continue
					}
					fmt.Println(string(line))
				}
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(scanCmd)

	scanCmd.Flags().StringVarP(&scanTarget, "url", "u", "", "目标URL (e.g., http://example.com)")
	scanCmd.Flags().StringVarP(&outputFile, "output", "o", "", "输出目录，'-' 表示 JSON 写 stdout")
	scanCmd.Flags().StringVarP(&commonFile, "common", "C", "", "目标列表文件，每行一个 URL")

	scanCmd.Flags().BoolP("verbose", "v", false, "详细输出（含响应预览）")
	scanCmd.Flags().Int("depth", 2, "目录递归深度，0 表示只扫根目录")
	scanCmd.Flags().StringP("extensions", "x", "", "扩展名列表，逗号分隔，如 php,bak,zip")
	scanCmd.Flags().String("proxy", "", "代理地址，支持 http:// 或 socks5://，如 http://127.0.0.1:8080")
	scanCmd.Flags().Bool("js-analysis", true, "从 JS 文件中提取接口并回灌扫描")
	scanCmd.Flags().Bool("calibrate", true, "扫描前自动校准，识别通配响应/软404")
	scanCmd.Flags().StringP("wordlist", "w", "", "自定义字典文件路径（默认加载 ./data 下全部 .txt）")
}

// withExtensionsCount 估算扩展名展开后的词表数量（仅用于横幅展示）
func withExtensionsCount(paths, extensions []string) int {
	count := len(paths)
	for _, p := range paths {
		if !strings.Contains(p, ".") {
			count += len(extensions)
		}
	}
	return count
}

// parseRateLimit 解析 "100/5s" 形式的速率限制参数
func parseRateLimit(s string) (int, time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, false
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	rate, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || rate <= 0 {
		return 0, 0, false
	}
	per, err := parseDuration(strings.TrimSpace(parts[1]))
	if err != nil || per <= 0 {
		return 0, 0, false
	}
	return rate, per, true
}

func mustGetString(cmd *cobra.Command, name string) string {
	v, _ := cmd.Flags().GetString(name)
	return v
}

// parseExtensions 解析逗号分隔的扩展名，去掉点前缀与空白
func parseExtensions(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimPrefix(strings.TrimSpace(part), ".")
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// loadWordlistFile 从单个文件加载字典路径
func loadWordlistFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

// loadDataDir 加载 ./data 下全部路径字典 .txt。
// User-Agent 列表与状态码黑名单不是扫描路径，需排除，否则会被当作 URL 请求。
func loadDataDir() ([]string, error) {
	dataDir := "./data"
	files, err := os.ReadDir(dataDir)
	if err != nil {
		utils.Error("读取data目录失败", zap.Error(err))
		return nil, err
	}

	var paths []string
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".txt") {
			continue
		}
		if isNonWordlistFile(file.Name()) {
			continue
		}
		lines, err := loadWordlistFile(filepath.Join(dataDir, file.Name()))
		if err != nil {
			utils.Error("读取文件内容失败", zap.String("file", file.Name()), zap.Error(err))
			continue
		}
		paths = append(paths, lines...)
	}
	return paths, nil
}

// isNonWordlistFile 判断 data 下的文件是否不属于扫描路径字典
func isNonWordlistFile(name string) bool {
	if strings.EqualFold(name, "user-agents.txt") {
		return true
	}
	return strings.HasSuffix(name, "_blacklist.txt")
}

// collectTargetsFrom 按 url > -C 文件 > stdin 的优先级收集目标
func collectTargetsFrom(urlFlag string) ([]string, error) {
	if urlFlag != "" {
		return []string{urlFlag}, nil
	}
	if commonFile != "" {
		return loadWordlistFile(commonFile)
	}
	// stdin 管道输入
	stat, err := os.Stdin.Stat()
	if err == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
		var targets []string
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
		if len(targets) > 0 {
			utils.Info("从 stdin 读取目标", zap.Int("count", len(targets)))
			return targets, nil
		}
	}
	return nil, fmt.Errorf("请提供目标URL（-u / -C 文件 / stdin 管道）")
}

func sanitizeTarget(target string) string {
	s := strings.ReplaceAll(target, "http://", "")
	s = strings.ReplaceAll(s, "https://", "")
	return strings.ReplaceAll(s, "/", "_")
}

func parseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if i, err := strconv.Atoi(s); err == nil {
		return time.Duration(i) * time.Millisecond, nil
	}
	return 0, fmt.Errorf("无法解析持续时间: %s", s)
}

func parseIntList(s string) []int {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]int, 0, len(parts))
	for _, part := range parts {
		if i, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
			result = append(result, i)
		}
	}
	return result
}

// printCalibration 输出校准结论
func printCalibration(cal *model.Calibration) {
	if cal.Wildcard {
		color.New(color.FgYellow, color.Bold).Fprintf(liveWriter,
			"[校准] 检测到通配响应（SPA/软404），已自动过滤 %d 类无效响应签名\n", len(cal.InvalidSignatures))
		return
	}
	color.New(color.FgGreen).Fprintf(liveWriter,
		"[校准] 未发现通配行为，共采集 %d 个探测样本\n", len(cal.Probes))
}

// printJSSummary 汇总 JS 接口提取情况
func printJSSummary(results []model.Result) {
	color.New(color.FgHiMagenta, color.Bold).Fprintln(liveWriter, "\n[JS 接口提取]")
	count := 0
	for _, r := range results {
		if len(r.JSEndpoints) == 0 {
			continue
		}
		fmt.Fprintf(liveWriter, "  %s (%d 个): %s\n", r.URL, len(r.JSEndpoints), strings.Join(r.JSEndpoints, ", "))
		count += len(r.JSEndpoints)
	}
	fmt.Fprintln(liveWriter)
	_ = count
}

func printSingleResult(result model.Result) {
	var statusColor *color.Color
	var statusIcon string

	switch {
	case result.StatusCode >= 200 && result.StatusCode < 300:
		statusColor = color.New(color.FgGreen, color.Bold)
		statusIcon = "✓"
	case result.StatusCode >= 300 && result.StatusCode < 400:
		statusColor = color.New(color.FgCyan, color.Bold)
		statusIcon = "→"
	case result.StatusCode == 403:
		statusColor = color.New(color.FgYellow, color.Bold)
		statusIcon = "⚠"
	case result.StatusCode >= 400 && result.StatusCode < 500:
		statusColor = color.New(color.FgYellow)
		statusIcon = "!"
	case result.StatusCode >= 500:
		statusColor = color.New(color.FgRed, color.Bold)
		statusIcon = "✗"
	default:
		statusColor = color.New(color.FgWhite)
		statusIcon = "?"
	}

	urlColor := color.New(color.FgBlue, color.Bold)

	var sizeColor *color.Color
	if result.ContentLength > 10000 {
		sizeColor = color.New(color.FgMagenta, color.Bold)
	} else if result.ContentLength > 1000 {
		sizeColor = color.New(color.FgMagenta)
	} else {
		sizeColor = color.New(color.FgHiBlack)
	}

	var timeColor *color.Color
	if result.ResponseTime > 2*time.Second {
		timeColor = color.New(color.FgRed)
	} else if result.ResponseTime > 1*time.Second {
		timeColor = color.New(color.FgYellow)
	} else {
		timeColor = color.New(color.FgGreen)
	}

	techColor := color.New(color.FgHiYellow, color.Bold)

	statusColor.Fprintf(liveWriter, "%s [%d] ", statusIcon, result.StatusCode)
	urlColor.Fprintf(liveWriter, "%s", result.URL)

	fmt.Fprintf(liveWriter, " (")
	sizeColor.Fprintf(liveWriter, "%s", formatFileSize(result.ContentLength))
	fmt.Fprintf(liveWriter, ") ")

	fmt.Fprintf(liveWriter, "[")
	timeColor.Fprintf(liveWriter, "%s", result.ResponseTime.Truncate(time.Millisecond))
	fmt.Fprintf(liveWriter, "]")

	if len(result.TechStack) > 0 {
		fmt.Fprintf(liveWriter, " [")
		techColor.Fprintf(liveWriter, "Tech: %s", strings.Join(result.TechStack, ", "))
		fmt.Fprintf(liveWriter, "]")
	}

	if server, ok := result.Headers["Server"]; ok {
		fmt.Fprintf(liveWriter, " [")
		color.New(color.FgCyan).Fprintf(liveWriter, "Server: %s", server)
		fmt.Fprintf(liveWriter, "]")
	}

	fmt.Fprintln(liveWriter)

	if verboseMode {
		headerColor := color.New(color.FgHiBlack)
		importantHeaders := []string{"Content-Type", "Location", "Set-Cookie", "X-Powered-By", "X-Frame-Options"}

		for _, header := range importantHeaders {
			if value, ok := result.Headers[header]; ok {
				headerColor.Fprintf(liveWriter, "    %s: %s\n", header, value)
			}
		}

		if result.Body != "" {
			body := result.Body
			if len(body) > 150 {
				body = body[:150] + "..."
			}
			body = strings.ReplaceAll(body, "\n", " ")
			body = strings.ReplaceAll(body, "\r", "")
			headerColor.Fprintf(liveWriter, "    Preview: %s\n", body)
		}

		fmt.Fprintln(liveWriter)
	}
}

func formatFileSize(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%dB", size)
	} else if size < 1024*1024 {
		return fmt.Sprintf("%.1fKB", float64(size)/1024)
	} else {
		return fmt.Sprintf("%.1fMB", float64(size)/(1024*1024))
	}
}

func printScanSummary(results []model.Result, target string) {
	if len(results) == 0 {
		color.New(color.FgRed).Fprintf(liveWriter, "\n[!] 未发现任何有效路径: %s\n\n", target)
		return
	}

	statusStats := make(map[int]int)
	for _, result := range results {
		statusStats[result.StatusCode]++
	}

	color.New(color.FgCyan, color.Bold).Fprintf(liveWriter, "\n[+] 扫描完成: %s\n", target)
	color.New(color.FgWhite).Fprintf(liveWriter, "[+] 发现 %d 个有效路径\n\n", len(results))

	color.New(color.FgHiBlue, color.Bold).Fprintln(liveWriter, "状态码统计:")
	for code, count := range statusStats {
		var statusColor *color.Color
		var statusDesc string

		switch {
		case code >= 200 && code < 300:
			statusColor = color.New(color.FgGreen, color.Bold)
			statusDesc = "成功"
		case code >= 300 && code < 400:
			statusColor = color.New(color.FgCyan, color.Bold)
			statusDesc = "重定向"
		case code == 403:
			statusColor = color.New(color.FgYellow, color.Bold)
			statusDesc = "禁止访问"
		case code >= 400 && code < 500:
			statusColor = color.New(color.FgYellow)
			statusDesc = "客户端错误"
		case code >= 500:
			statusColor = color.New(color.FgRed, color.Bold)
			statusDesc = "服务端错误"
		default:
			statusColor = color.New(color.FgWhite)
			statusDesc = "其他"
		}

		statusColor.Fprintf(liveWriter, "  [%d] %s: %d 个\n", code, statusDesc, count)
	}
	fmt.Fprintln(liveWriter)
}

func printResultsByStatus(results []model.Result) {
	if len(results) == 0 {
		return
	}

	grouped := make(map[int][]model.Result)
	for _, result := range results {
		grouped[result.StatusCode] = append(grouped[result.StatusCode], result)
	}

	priority := []int{200, 201, 202, 204, 301, 302, 303, 307, 308, 403, 401, 405, 500, 502, 503}

	for _, code := range priority {
		if codeResults, exists := grouped[code]; exists {
			printStatusGroup(code, codeResults)
			delete(grouped, code)
		}
	}

	for code, codeResults := range grouped {
		printStatusGroup(code, codeResults)
	}
}

func printStatusGroup(statusCode int, results []model.Result) {
	if len(results) == 0 {
		return
	}

	var headerColor *color.Color
	var statusDesc string
	var statusIcon string

	switch {
	case statusCode >= 200 && statusCode < 300:
		headerColor = color.New(color.FgGreen, color.Bold)
		statusDesc = "成功响应"
		statusIcon = "✓"
	case statusCode >= 300 && statusCode < 400:
		headerColor = color.New(color.FgCyan, color.Bold)
		statusDesc = "重定向"
		statusIcon = "→"
	case statusCode == 403:
		headerColor = color.New(color.FgYellow, color.Bold)
		statusDesc = "禁止访问"
		statusIcon = "⚠"
	case statusCode >= 400 && statusCode < 500:
		headerColor = color.New(color.FgYellow)
		statusDesc = "客户端错误"
		statusIcon = "!"
	case statusCode >= 500:
		headerColor = color.New(color.FgRed, color.Bold)
		statusDesc = "服务端错误"
		statusIcon = "✗"
	default:
		headerColor = color.New(color.FgWhite)
		statusDesc = "其他响应"
		statusIcon = "?"
	}

	headerColor.Fprintf(liveWriter, "%s [%d] %s (%d 个结果):\n", statusIcon, statusCode, statusDesc, len(results))

	for _, result := range results {
		printSingleResult(result)
	}

	fmt.Fprintln(liveWriter)
}

func printScanBanner(target string, wordlistSize, concurrency int, timeout time.Duration) {
	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, "\n╔══════════════════════════════════════════════════════════════════════════════╗")
	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, "║                        exposur scan（单能力模式）                            ║")
	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, "║   纯目录扫描（递归/校准/JS提取）— 供给面发现请用 discover                     ║")
	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, "╚══════════════════════════════════════════════════════════════════════════════╝")

	color.New(color.FgHiWhite, color.Bold).Fprintln(liveWriter, "\n[扫描配置]")
	color.New(color.FgWhite).Fprintf(liveWriter, "目标URL:     ")
	color.New(color.FgHiBlue, color.Bold).Fprintf(liveWriter, "%s\n", target)

	color.New(color.FgWhite).Fprintf(liveWriter, "字典大小:    ")
	color.New(color.FgHiGreen, color.Bold).Fprintf(liveWriter, "%d 个路径\n", wordlistSize)

	color.New(color.FgWhite).Fprintf(liveWriter, "并发线程:    ")
	color.New(color.FgHiYellow, color.Bold).Fprintf(liveWriter, "%d\n", concurrency)

	color.New(color.FgWhite).Fprintf(liveWriter, "请求超时:    ")
	color.New(color.FgHiMagenta, color.Bold).Fprintf(liveWriter, "%s\n", timeout)

	color.New(color.FgHiWhite, color.Bold).Fprintln(liveWriter, "\n[状态码说明]")
	color.New(color.FgGreen, color.Bold).Fprintf(liveWriter, "✓ 2xx ")
	color.New(color.FgWhite).Fprintf(liveWriter, "成功响应  ")
	color.New(color.FgCyan, color.Bold).Fprintf(liveWriter, "→ 3xx ")
	color.New(color.FgWhite).Fprintf(liveWriter, "重定向  ")
	color.New(color.FgYellow, color.Bold).Fprintf(liveWriter, "⚠ 403 ")
	color.New(color.FgWhite).Fprintf(liveWriter, "禁止访问  ")
	color.New(color.FgYellow).Fprintf(liveWriter, "! 4xx ")
	color.New(color.FgWhite).Fprintf(liveWriter, "客户端错误  ")
	color.New(color.FgRed, color.Bold).Fprintf(liveWriter, "✗ 5xx ")
	color.New(color.FgWhite).Fprintln(liveWriter, "服务端错误")

	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, "\n"+strings.Repeat("=", 80))
	color.New(color.FgHiWhite, color.Bold).Fprintf(liveWriter, "开始扫描 %s\n", target)
	color.New(color.FgHiCyan, color.Bold).Fprintln(liveWriter, strings.Repeat("=", 80))
	fmt.Fprintln(liveWriter)
}
