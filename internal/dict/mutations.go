package dict

import (
	"bufio"
	"os"
	"sort"
	"strings"
	"sync"
)

// Dictionary 表示扫描字典
type Dictionary struct {
	Paths      []string
	Priorities map[string]int
	mu         sync.RWMutex
}

// NewDictionary 创建新的字典实例
func NewDictionary() *Dictionary {
	return &Dictionary{
		Paths:      make([]string, 0),
		Priorities: make(map[string]int),
	}
}

// LoadFromFile 从文件加载字典
func (d *Dictionary) LoadFromFile(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		path := strings.TrimSpace(scanner.Text())
		if path != "" && !strings.HasPrefix(path, "#") {
			d.AddPath(path)
		}
	}

	return scanner.Err()
}

// AddPath 添加路径到字典
func (d *Dictionary) AddPath(path string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, p := range d.Paths {
		if p == path {
			return
		}
	}

	d.Paths = append(d.Paths, path)
	d.Priorities[path] = 0
}

// GetPaths 获取所有路径（按优先级排序）
func (d *Dictionary) GetPaths() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	paths := make([]string, len(d.Paths))
	copy(paths, d.Paths)

	sort.Slice(paths, func(i, j int) bool {
		return d.Priorities[paths[i]] > d.Priorities[paths[j]]
	})

	return paths
}

// UpdatePriority 更新路径优先级
func (d *Dictionary) UpdatePriority(path string, delta int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, exists := d.Priorities[path]; exists {
		d.Priorities[path] += delta
	}
}

// GenerateAdaptivePaths 生成自适应路径
func (d *Dictionary) GenerateAdaptivePaths(patterns []string, extensions []string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, pattern := range patterns {
		d.Paths = append(d.Paths, pattern)
		d.Priorities[pattern] = 0

		for _, ext := range extensions {
			path := pattern
			if !strings.HasSuffix(pattern, ".") && !strings.HasPrefix(ext, ".") {
				path += "."
			}
			path += ext

			d.Paths = append(d.Paths, path)
			d.Priorities[path] = 0
		}
	}
}

// AdjustPrioritiesByResponse 根据响应调整优先级
func (d *Dictionary) AdjustPrioritiesByResponse(path string, statusCode int, contentLength int) {
	switch {
	case statusCode >= 200 && statusCode < 300:
		d.UpdatePriority(path, 10)
		d.boostSimilarPaths(path, 5)
	case statusCode == 403:
		d.UpdatePriority(path, 8)
		d.boostSimilarPaths(path, 4)
	case statusCode >= 500:
		d.UpdatePriority(path, 6)
		d.boostSimilarPaths(path, 3)
	}
}

// boostSimilarPaths 提升相似路径的优先级
func (d *Dictionary) boostSimilarPaths(path string, boost int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	parts := strings.Split(path, "/")
	if len(parts) <= 1 {
		return
	}

	lastPart := parts[len(parts)-1]
	prefix := strings.Join(parts[:len(parts)-1], "/")

	for p := range d.Priorities {
		if strings.HasPrefix(p, prefix) && p != path {
			d.Priorities[p] += boost / 2
		}
	}

	extParts := strings.Split(lastPart, ".")
	if len(extParts) > 1 {
		ext := extParts[len(extParts)-1]
		for p := range d.Priorities {
			if strings.HasSuffix(p, "."+ext) && p != path {
				d.Priorities[p] += boost / 2
			}
		}
	}
}

// GenerateMutations 生成变异路径
func (d *Dictionary) GenerateMutations(techStack []string) {
	var patterns []string
	var extensions []string

	for _, tech := range techStack {
		switch {
		case strings.Contains(strings.ToLower(tech), "php"):
			extensions = append(extensions, "php", "php.bak", "php~", "php.old")
			patterns = append(patterns, "config", "admin", "backup", "db")
		case strings.Contains(strings.ToLower(tech), "asp"):
			extensions = append(extensions, "asp", "aspx", "ashx", "asmx")
			patterns = append(patterns, "web", "admin", "backup", "db")
		case strings.Contains(strings.ToLower(tech), "java"):
			extensions = append(extensions, "jsp", "do", "action", "java")
			patterns = append(patterns, "servlet", "admin", "backup", "db")
		case strings.Contains(strings.ToLower(tech), "node") || strings.Contains(strings.ToLower(tech), "express"):
			extensions = append(extensions, "js", "json", "node")
			patterns = append(patterns, "api", "admin", "backup", "db")
		case strings.Contains(strings.ToLower(tech), "django") || strings.Contains(strings.ToLower(tech), "python"):
			extensions = append(extensions, "py", "pyc", "pyo")
			patterns = append(patterns, "admin", "static", "media", "db")
		}
	}

	extensions = uniqueStrings(extensions)
	patterns = uniqueStrings(patterns)

	d.GenerateAdaptivePaths(patterns, extensions)
}

// uniqueStrings 去除字符串切片中的重复项
func uniqueStrings(input []string) []string {
	unique := make(map[string]bool)
	for _, s := range input {
		unique[s] = true
	}

	result := make([]string, 0, len(unique))
	for s := range unique {
		result = append(result, s)
	}

	return result
}
