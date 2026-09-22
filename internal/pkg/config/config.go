package config

import (
	"fmt"

	"github.com/spf13/viper"
)

// Config 应用配置结构
type Config struct {
	Logging LoggingConfig `mapstructure:"logging"`
}

// LoggingConfig 日志配置
type LoggingConfig struct {
	Level string `mapstructure:"level"`
	Dir   string `mapstructure:"dir"`
}

// Manager 配置管理器
type Manager struct {
	config *Config
	viper  *viper.Viper
}

// NewManager 创建配置管理器
func NewManager() *Manager {
	return &Manager{
		viper: viper.New(),
	}
}

// Load 加载配置文件
func (m *Manager) Load(configPath string) error {
	if configPath != "" {
		m.viper.SetConfigFile(configPath)
	} else {
		m.viper.SetConfigName("dirmap")
		m.viper.SetConfigType("yaml")
		m.viper.AddConfigPath(".")
		m.viper.AddConfigPath("./configs")
		m.viper.AddConfigPath("$HOME/.diraiscan")
		m.viper.AddConfigPath("/etc/diraiscan")
	}

	m.viper.SetEnvPrefix("DIRAISCAN")
	m.viper.AutomaticEnv()

	m.setDefaults()

	if err := m.viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			fmt.Printf("Warning: Config file not found, using defaults\n")
		} else {
			return fmt.Errorf("failed to read config file: %w", err)
		}
	}

	m.config = &Config{}
	if err := m.viper.Unmarshal(m.config); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}

	if err := m.validate(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	return nil
}

// setDefaults 设置默认配置值
func (m *Manager) setDefaults() {
	m.viper.SetDefault("logging.level", "info")
	m.viper.SetDefault("logging.dir", "./logs")
}

// validate 验证配置
func (m *Manager) validate() error {
	validLogLevels := []string{"debug", "info", "warn", "error", "fatal"}
	if !contains(validLogLevels, m.config.Logging.Level) {
		return fmt.Errorf("invalid log level: %s", m.config.Logging.Level)
	}
	return nil
}

// Get 获取配置
func (m *Manager) Get() *Config {
	return m.config
}

// contains 检查切片是否包含指定元素
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// 兼容性函数
var globalManager *Manager

// LoadConfig 加载配置文件（兼容性函数）
func LoadConfig(configPath string) error {
	if globalManager == nil {
		globalManager = NewManager()
	}
	return globalManager.Load(configPath)
}

// GetConfig 获取全局配置（兼容性函数）
func GetConfig() *Config {
	if globalManager == nil {
		globalManager = NewManager()
		_ = globalManager.Load("")
	}
	return globalManager.Get()
}
