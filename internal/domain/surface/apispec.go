package surface

import (
	"encoding/json"
	"fmt"
	"strings"
)

// APISpec 从 swagger/openapi 规范中提取的结构
type APISpec struct {
	Format  string   `json:"format"` // swagger2 / openapi3
	Title   string   `json:"title,omitempty"`
	Version string   `json:"version,omitempty"`
	BaseURL string   `json:"base_url,omitempty"`
	Paths   []string `json:"paths"` // method + path 组合，如 "GET /api/users"
}

// ParseAPISpec 解析 swagger2 / openapi3 规范正文。
// 返回 nil 表示不是有效规范。
func ParseAPISpec(body []byte) *APISpec {
	var doc map[string]interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}

	spec := &APISpec{}

	if v, ok := doc["swagger"].(string); ok && strings.HasPrefix(v, "2.") {
		spec.Format = "swagger2"
	} else if v, ok := doc["openapi"].(string); ok {
		spec.Format = "openapi3"
		_ = v
	} else {
		return nil
	}

	if info, ok := doc["info"].(map[string]interface{}); ok {
		if t, ok := info["title"].(string); ok {
			spec.Title = t
		}
		if ver, ok := info["version"].(string); ok {
			spec.Version = ver
		}
	}

	if base, ok := doc["basePath"].(string); ok && base != "" {
		spec.BaseURL = base
	}
	if servers, ok := doc["servers"].([]interface{}); ok && len(servers) > 0 {
		if s, ok := servers[0].(map[string]interface{}); ok {
			if u, ok := s["url"].(string); ok {
				spec.BaseURL = u
			}
		}
	}

	paths, ok := doc["paths"].(map[string]interface{})
	if !ok || len(paths) == 0 {
		return spec
	}

	for path, item := range paths {
		methods := map[string]bool{}
		if m, ok := item.(map[string]interface{}); ok {
			for k := range m {
				switch strings.ToLower(k) {
				case "get", "post", "put", "delete", "patch", "head", "options":
					methods[strings.ToUpper(k)] = true
				}
			}
		}
		if len(methods) == 0 {
			spec.Paths = append(spec.Paths, path) // 无 methods 字段时保留裸路径
			continue
		}
		for m := range methods {
			spec.Paths = append(spec.Paths, m+" "+path)
		}
	}
	return spec
}

// APISpecFindings 由规范生成 Finding：一条总览 + 值得关注的高危操作提示
func APISpecFindings(spec *APISpec, sourceURL string) []Finding {
	if spec == nil || len(spec.Paths) == 0 {
		return nil
	}
	f := Finding{
		Category:   CatAPISpec,
		Severity:   SevHigh,
		URL:        sourceURL,
		Title:      fmt.Sprintf("API 规范可解析（%s，%d 个操作）", spec.Format, len(spec.Paths)),
		Confidence: 0.95,
		Source:     "api_spec",
		Evidence: Evidence{
			Matched: spec.Format,
			Details: map[string]interface{}{
				"paths":  spec.Paths,
				"titles": spec.Title,
			},
		},
		NextSteps: []NextStep{{
			Action:      "parse",
			Target:      sourceURL,
			Description: "对照规范逐个测试未授权访问，重点关注写操作（POST/PUT/DELETE）与带 token 参数的接口",
		}},
	}

	var findings []Finding
	findings = append(findings, f)

	// 高危操作（写操作 + 敏感关键字）单独提示，方便 Agent 优先测试
	var interesting []string
	for _, p := range spec.Paths {
		lp := strings.ToLower(p)
		if strings.HasPrefix(lp, "post ") || strings.HasPrefix(lp, "put ") ||
			strings.HasPrefix(lp, "delete ") || strings.HasPrefix(lp, "patch ") {
			interesting = append(interesting, p)
			continue
		}
		for _, kw := range []string{"admin", "internal", "debug", "export", "download", "upload", "config", "user", "token", "secret"} {
			if strings.Contains(lp, kw) {
				interesting = append(interesting, p)
				break
			}
		}
	}
	if len(interesting) > 0 {
		findings = append(findings, Finding{
			Category:   CatAPISpec,
			Severity:   SevMedium,
			URL:        sourceURL,
			Title:      "API 规范中存在高风险敏感操作",
			Confidence: 0.8,
			Source:     "api_spec",
			Evidence: Evidence{
				Details: map[string]interface{}{"sensitive_operations": interesting},
			},
			NextSteps: []NextStep{{
				Action:      "probe",
				Target:      spec.BaseURL,
				Description: "优先对这些操作做鉴权测试（无 token / 低权限 token / 过期 token）",
			}},
		})
	}
	return findings
}

// GraphQLIntrospectionQuery 标准 introspection 查询（取查询与变更列表）
const GraphQLIntrospectionQuery = `{"query":"{ __schema { queryType { name } mutationType { name } types { name kind fields { name } } } }"}`

// GraphQLFinding 判断 GraphQL 端点是否开放 introspection
func GraphQLFinding(body []byte, endpoint string) *Finding {
	var resp struct {
		Data struct {
			Schema struct {
				QueryType    *struct{ Name string } `json:"queryType"`
				MutationType *struct{ Name string } `json:"mutationType"`
				Types        []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil
	}
	if resp.Data.Schema.QueryType == nil && len(resp.Data.Schema.Types) == 0 {
		return nil
	}

	var queries, mutations []string
	if resp.Data.Schema.QueryType != nil {
		queries = append(queries, resp.Data.Schema.QueryType.Name)
	}
	if resp.Data.Schema.MutationType != nil {
		mutations = append(mutations, resp.Data.Schema.MutationType.Name)
	}
	for _, t := range resp.Data.Schema.Types {
		for _, f := range t.Fields {
			queries = append(queries, t.Name+"."+f.Name)
		}
	}

	return &Finding{
		Category:   CatAPISpec,
		Severity:   SevHigh,
		URL:        endpoint,
		Title:      "GraphQL introspection 开放",
		Confidence: 0.95,
		Source:     "graphql",
		Evidence: Evidence{
			Details: map[string]interface{}{
				"query_fields":   queries[:min(len(queries), 50)],
				"mutation_types": mutations,
				"type_count":     len(resp.Data.Schema.Types),
			},
		},
		NextSteps: []NextStep{{
			Action:      "parse",
			Target:      endpoint,
			Description: "introspection 已开放：直接拉取完整 schema，批量测试查询/变更的鉴权",
		}},
	}
}

// SourceMapHintFromJS 从 JS 正文提取 sourceMappingURL 引用
func SourceMapHintFromJS(jsURL, body string) string {
	for _, line := range strings.Split(body, "\n") {
		if i := strings.Index(line, "sourceMappingURL="); i >= 0 {
			v := strings.TrimSpace(line[i+len("sourceMappingURL="):])
			v = strings.Trim(v, "*/")
			v = strings.TrimSpace(v)
			if v == "" || strings.HasPrefix(v, "data:") {
				return ""
			}
			return absolutize(v, jsURL)
		}
	}
	return ""
}

// SourceMapFinding 命中 .js.map 后的 Finding
func SourceMapFinding(mapURL string, length int64) Finding {
	return Finding{
		Category:   CatSourceMap,
		Severity:   SevHigh,
		URL:        mapURL,
		Title:      "JS SourceMap 暴露（可还原源码）",
		Confidence: 0.9,
		Source:     "sourcemap",
		Evidence: Evidence{
			ContentLength: length,
			Matched:       "sourcesContent",
		},
		NextSteps: []NextStep{{
			Action:      "fetch",
			Target:      mapURL,
			Description: "还原源码：提取业务逻辑、内部接口、硬编码密钥",
		}},
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
