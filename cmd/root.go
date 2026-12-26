package cmd

import (
	"fmt"
	"os"

	"github.com/YIbaikaishui/exposur/internal/domain/model"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	version = "2.0.0"
	rootCmd = &cobra.Command{
		Use:   "exposur",
		Short: "exposur - 面向 Agent 的 Web 供给面发现引擎",
		Long: `exposur 是一个面向 AI Agent 的 Web 供给面发现引擎。

与目录扫描器（dirsearch/ffuf）的差异：不拼词表总量，拼供给面覆盖度。
一条 discover 流水线返回目标的完整暴露画像：

  - 入口画像：协议/重定向/标题/指纹/登录页/TLS
  - 泄露模式：.git/.env/备份/数据库 dump/调试端点（高价值模式库）
  - API 规范： swagger/openapi/graphql 发现与全量解析
  - 密钥扫描： AK/SK、GitHub Token、JWT、私钥块、数据库 URI
  - JS 深挖：   接口提取、sourcemap 发现、密钥扫描

输出为带 category/severity/confidence/evidence/next_steps 的结构化发现，
Agent 可直接消费并决策下一步动作。`,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}
)

// Execute 执行根命令
func Execute() error {
	// JSON 输出模式（-o -）：横幅与进度走 stderr，stdout 只保留 JSON
	if jsonStdoutMode(os.Args[1:]) {
		color.Output = os.Stderr
		liveWriter = os.Stderr
		model.ProgressOut = os.Stderr
	}
	printBanner() // 打印横幅
	return rootCmd.Execute()
}

// jsonStdoutMode 预检命令行参数，判断结果是否以 JSON 写到 stdout
func jsonStdoutMode(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-o-", "--output=-":
			return true
		case "-o", "--output":
			if i+1 < len(args) && args[i+1] == "-" {
				return true
			}
		}
	}
	return false
}

func init() {
	rootCmd.PersistentFlags().StringP("config", "c", "", "配置文件路径")
	rootCmd.PersistentFlags().StringP("output", "o", "", "输出文件路径")
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "详细输出模式")

	rootCmd.PersistentFlags().StringP("url", "u", "", "目标URL (必填)")
	rootCmd.PersistentFlags().StringP("wordlist", "w", "", "自定义字典路径（默认使用内置字典）")
	rootCmd.PersistentFlags().StringP("status-codes", "", "200,403,500", "仅显示指定状态码的结果")
	rootCmd.PersistentFlags().IntP("threads", "t", 50, "并发线程数")
	rootCmd.PersistentFlags().StringP("timeout", "", "5s", "请求超时时间")

	rootCmd.PersistentFlags().StringP("mode", "m", "fast", "扫描模式: fast/deep/stealth")
	rootCmd.PersistentFlags().StringP("tech-detect", "", "quick", "技术栈识别深度: quick/full")

	rootCmd.PersistentFlags().BoolP("ai-enable", "", false, "启用AI分析（需Ollama服务）")
	rootCmd.PersistentFlags().StringP("ai-model", "", "deepseek-r1", "指定AI模型")
	rootCmd.PersistentFlags().StringP("ai-endpoint", "", "http://localhost:11434", "Ollama服务地址")

	rootCmd.PersistentFlags().StringP("rate-limit", "", "", "速率限制（如100/5s）")
	rootCmd.PersistentFlags().IntP("retries", "r", 1, "失败请求重试次数")
	rootCmd.PersistentFlags().StringP("delay", "d", "", "请求间固定延迟")

	rootCmd.PersistentFlags().StringP("header", "H", "", "自定义HTTP头")

	rootCmd.PersistentFlags().StringP("exclude-status", "", "404", "排除指定状态码的结果")
	rootCmd.PersistentFlags().IntP("exclude-size", "", 0, "排除特定大小的响应（字节）")

	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "显示版本信息",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "exposur 版本 %s\n", version)
		},
	})
}

func printBanner() {
	banner := `
███████╗██╗  ██╗██████╗  ██████╗ ███████╗██╗   ██╗██████╗
██╔════╝╚██╗██╔╝██╔══██╗██╔═══██╗██╔════╝██║   ██║██╔══██╗
█████╗   ╚███╔╝ ██████╔╝██║   ██║███████╗██║   ██║██████╔╝
██╔══╝   ██╔██╗ ██╔═══╝ ██║   ██║╚════██║██║   ██║██╔══██╗
███████╗██╔╝ ██╗██║     ╚██████╔╝███████║╚██████╔╝██║  ██║
╚══════╝╚═╝  ╚═╝╚═╝      ╚═════╝ ╚══════╝ ╚══════╝ ╚═╝  ╚═╝
                                                        v%s
`
	fmt.Fprintln(liveWriter, color.New(color.FgHiMagenta).Sprintf(banner, version))
	color.New(color.FgHiWhite).Fprintln(liveWriter, "面向 Agent 的 Web 供给面发现引擎 | discover 是主命令，scan 为单能力模式")
	fmt.Fprintln(liveWriter)
}
