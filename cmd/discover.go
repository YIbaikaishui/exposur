package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/YIbaikaishui/exposur/internal/domain/surface"
	"github.com/YIbaikaishui/exposur/internal/pkg/utils"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

var discoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Web 供给面发现：画像 · 泄露 · API 规范 · 密钥 · JS 接口",
	Long: `对目标执行供给面发现，输出面向 Agent 的结构化发现列表。

流水线：
  1. 入口画像      协议/重定向链/标题/指纹/登录页/JS 引用/TLS 证书
  2. 泄露模式      .git/.env/SVN/备份/数据库dump/调试端等高价值模式库
  3. API 规范      swagger/openapi/graphql 发现与解析，提取全部操作
  4. 密钥扫描      AK/SK、GitHub Token、JWT、私钥块、数据库 URI 等
  5. JS 深挖       接口提取、sourcemap 发现、密钥扫描

每条发现包含 category/severity/confidence/evidence/next_steps，
可直接被 AI Agent 消费并决策下一步动作。`,
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()

		verbose, _ := cmd.Flags().GetBool("verbose")
		outputFile, _ := cmd.Flags().GetString("output")
		proxy, _ := cmd.Flags().GetString("proxy")
		threads, _ := cmd.Flags().GetInt("threads")
		timeout, terr := parseDuration(mustGetString(cmd, "timeout"))
		if terr != nil {
			timeout = 8_000_000_000 // 8s
		}
		jsAnalysis, _ := cmd.Flags().GetBool("js-analysis")
		extraRaw, _ := cmd.Flags().GetString("path")

		stdoutJSON = outputFile == "-"
		if stdoutJSON {
			liveWriter = os.Stderr
			color.Output = os.Stderr
		}

		urlFlag, _ := cmd.Flags().GetString("url")
		targets, err := collectTargetsFrom(urlFlag)
		if err != nil {
			return err
		}

		var extraPaths []string
		for _, p := range strings.Split(extraRaw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				extraPaths = append(extraPaths, p)
			}
		}

		for _, target := range targets {
			opts := surface.Options{
				Target:      target,
				Concurrency: threads,
				Timeout:     timeout,
				Proxy:       proxy,
				JSAnalysis:  jsAnalysis,
				ExtraPaths:  extraPaths,
			}

			printDiscoverBanner(target)
			utils.Info("供给面发现开始", zap.String("target", target))

			pipe, perr := surface.NewPipeline(opts)
			if perr != nil {
				return fmt.Errorf("初始化管线失败: %w", perr)
			}
			result, rerr := pipe.Run()
			if rerr != nil {
				return fmt.Errorf("发现流程失败: %w", rerr)
			}

			printCalibrationSummary(result.Calibration)
			printFindingsSummary(result.Findings, verbose)
			utils.Info("供给面发现完成",
				zap.String("target", target),
				zap.Int("findings", len(result.Findings)),
				zap.Int64("duration_ms", result.DurationMS),
			)

			if outputFile == "-" {
				for _, f := range result.Findings {
					line, merr := json.Marshal(f)
					if merr != nil {
						continue
					}
					fmt.Println(string(line))
				}
				continue
			}

			if outputFile == "" {
				outputFile = "results"
			}
			if err := os.MkdirAll(outputFile, 0755); err != nil {
				return err
			}
			resultFile := filepath.Join(outputFile, fmt.Sprintf("surface_%s.json", sanitizeTarget(target)))
			data, merr := json.MarshalIndent(result, "", "    ")
			if merr != nil {
				return merr
			}
			if err := os.WriteFile(resultFile, data, 0644); err != nil {
				return err
			}
			fmt.Fprintf(liveWriter, "\n[+] 结果已写入: %s\n", resultFile)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(discoverCmd)

	discoverCmd.Flags().StringP("url", "u", "", "目标URL (e.g., http://example.com)")
	discoverCmd.Flags().StringVarP(&commonFile, "common", "C", "", "目标列表文件，每行一个 URL")
	discoverCmd.Flags().StringP("output", "o", "", "输出目录或 '-'（JSON Lines 到 stdout）")
	discoverCmd.Flags().StringP("proxy", "", "", "代理地址 http:// 或 socks5://")
	discoverCmd.Flags().IntP("threads", "t", 20, "并发探测数")
	discoverCmd.Flags().StringP("timeout", "", "8s", "单请求超时")
	discoverCmd.Flags().BoolP("js-analysis", "", true, "启用 JS 深挖（接口/密钥/sourcemap）")
	discoverCmd.Flags().StringP("path", "p", "", "追加自定义路径，逗号分隔")
	discoverCmd.Flags().BoolP("verbose", "v", false, "输出带完整 next_steps 与 evidence")
}

func printDiscoverBanner(target string) {
	color.New(color.FgHiMagenta, color.Bold).Fprintln(liveWriter, "\n╔══════════════════════════════════════════════════════════════════════════════╗")
	color.New(color.FgHiMagenta, color.Bold).Fprintln(liveWriter, "║                            exposur · discover                                ║")
	color.New(color.FgHiMagenta, color.Bold).Fprintln(liveWriter, "║              Web 供给面发现（画像 / 泄露 / 规范 / 密钥 / JS）                ║")
	color.New(color.FgHiMagenta, color.Bold).Fprintln(liveWriter, "╚══════════════════════════════════════════════════════════════════════════════╝")
	fmt.Fprintf(liveWriter, "目标: %s\n\n", target)
}

func printCalibrationSummary(cal *surface.CalibInfo) {
	if cal == nil {
		return
	}
	if cal.Wildcard {
		color.New(color.FgYellow).Fprintf(liveWriter,
			"[校准] 通配响应站点，已过滤 %d 类无效签名\n", cal.InvalidSignatures)
		return
	}
	color.New(color.FgGreen).Fprintf(liveWriter, "[校准] 未发现通配行为\n")
}

var severityColors = map[surface.Severity]*color.Color{
	surface.SevCritical: color.New(color.FgRed, color.Bold),
	surface.SevHigh:     color.New(color.FgRed),
	surface.SevMedium:   color.New(color.FgYellow),
	surface.SevLow:      color.New(color.FgHiBlack),
	surface.SevInfo:     color.New(color.FgWhite),
}

func printFindingsSummary(findings []surface.Finding, verbose bool) {
	if len(findings) == 0 {
		color.New(color.FgRed).Fprintln(liveWriter, "[!] 未发现供给面暴露点")
		return
	}

	counts := map[surface.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(liveWriter, "发现 %d 条 (critical=%d high=%d medium=%d low=%d info=%d)\n\n",
		len(findings), counts[surface.SevCritical], counts[surface.SevHigh],
		counts[surface.SevMedium], counts[surface.SevLow], counts[surface.SevInfo])

	sorted := append([]surface.Finding{}, findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Severity.Rank() != sorted[j].Severity.Rank() {
			return sorted[i].Severity.Rank() > sorted[j].Severity.Rank()
		}
		return sorted[i].URL < sorted[j].URL
	})

	for _, f := range sorted {
		c := severityColors[f.Severity]
		if c == nil {
			c = color.New(color.FgWhite)
		}
		c.Fprintf(liveWriter, "[%s] %s — %s\n", strings.ToUpper(string(f.Severity)), f.Title, f.URL)
		if len(f.Evidence.Matched) > 0 {
			fmt.Fprintf(liveWriter, "       matched: %s\n", f.Evidence.Matched)
		}
		if dt, ok := f.Evidence.Details["endpoints"].([]string); ok && len(dt) > 0 {
			fmt.Fprintf(liveWriter, "       endpoints: %s\n", strings.Join(dt, ", "))
		}
		if dt, ok := f.Evidence.Details["paths"].([]string); ok && len(dt) > 0 {
			fmt.Fprintf(liveWriter, "       paths(%d): %s\n", len(dt), strings.Join(firstN(dt, 8), ", "))
		}
		if dt, ok := f.Evidence.Details["context"].(string); ok && dt != "" {
			fmt.Fprintf(liveWriter, "       context: %s\n", dt)
		}
		if verbose {
			for _, s := range f.NextSteps {
				fmt.Fprintf(liveWriter, "       → [%s] %s: %s\n", s.Action, s.Target, s.Description)
			}
		}
	}
	fmt.Fprintln(liveWriter)
}

func firstN(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	return items[:n]
}
