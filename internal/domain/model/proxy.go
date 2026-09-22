package model

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
)

// proxyDialer 描述一个可用的代理 dialer
type proxyDialer struct {
	addr     string // 代理服务器地址 host:port
	scheme   string // http / https / socks5
	user     string
	password string
	timeout  time.Duration
}

// Dial 实现 fasthttp.Dial，根据代理类型建立到目标的隧道连接。
// 对 HTTPS 目标，fasthttp 会在本函数返回的连接之上自行完成 TLS。
func (p *proxyDialer) Dial(addr string) (net.Conn, error) {
	switch p.scheme {
	case "socks5", "socks5h":
		return p.dialSOCKS5(addr)
	default:
		return p.dialHTTPConnect(addr)
	}
}

// dialHTTPConnect 通过 HTTP 代理的 CONNECT 隧道连接目标
func (p *proxyDialer) dialHTTPConnect(addr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", p.addr, p.timeout)
	if err != nil {
		return nil, fmt.Errorf("连接代理 %s 失败: %w", p.addr, err)
	}

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if p.user != "" {
		basic := basicAuth(p.user, p.password)
		req += "Proxy-Authorization: Basic " + basic + "\r\n"
	}
	req += "\r\n"

	if err := conn.SetDeadline(time.Now().Add(p.timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("发送 CONNECT 请求失败: %w", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("读取代理响应失败: %w", err)
	}
	if !strings.Contains(statusLine, " 200 ") {
		conn.Close()
		return nil, fmt.Errorf("代理拒绝 CONNECT 请求: %s", strings.TrimSpace(statusLine))
	}
	// 消费剩余响应头
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("读取代理响应头失败: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	// 隧道已建立，清除 deadline 交给上层控制
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialSOCKS5 通过 SOCKS5 代理连接目标（支持无认证与用户密码认证）
func (p *proxyDialer) dialSOCKS5(addr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", p.addr, p.timeout)
	if err != nil {
		return nil, fmt.Errorf("连接代理 %s 失败: %w", p.addr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(p.timeout)); err != nil {
		conn.Close()
		return nil, err
	}

	// 握手：声明支持的认证方法
	methods := []byte{socks5NoAuth}
	if p.user != "" {
		methods = []byte{socks5NoAuth, socks5UserPass}
	}
	greeting := append([]byte{socks5Version, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 握手失败: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("读取 SOCKS5 握手响应失败: %w", err)
	}
	if resp[0] != socks5Version {
		conn.Close()
		return nil, fmt.Errorf("非 SOCKS5 代理响应")
	}

	switch resp[1] {
	case socks5UserPass:
		if p.user == "" {
			conn.Close()
			return nil, fmt.Errorf("SOCKS5 代理要求认证，但未提供用户名/密码")
		}
		if err := socks5Auth(conn, p.user, p.password); err != nil {
			conn.Close()
			return nil, err
		}
	case socks5NoAuth:
		// 无需认证
	default:
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 代理拒绝了所有认证方法 (method=0x%02x)", resp[1])
	}

	// 连接请求
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("无效目标地址 %s: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("无效端口: %s", portStr)
	}

	req := []byte{socks5Version, socks5CmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, socks5AtypeIPv4)
			req = append(req, ip4...)
		} else {
			req = append(req, socks5AtypeIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, fmt.Errorf("目标域名过长: %s", host)
		}
		req = append(req, socks5AtypeDomain, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	req = append(req, portBytes...)

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("发送 SOCKS5 连接请求失败: %w", err)
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		return nil, fmt.Errorf("读取 SOCKS5 连接响应失败: %w", err)
	}
	if reply[1] != socks5ReplySucceeded {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 连接被拒绝 (reply=0x%02x)", reply[1])
	}

	// 跳过绑定地址
	var skipLen int
	switch reply[3] {
	case socks5AtypeIPv4:
		skipLen = net.IPv4len
	case socks5AtypeIPv6:
		skipLen = net.IPv6len
	case socks5AtypeDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			conn.Close()
			return nil, err
		}
		skipLen = int(lenBuf[0])
	}
	if _, err := io.ReadFull(conn, make([]byte, skipLen+2)); err != nil {
		conn.Close()
		return nil, err
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

const (
	socks5Version        = 0x05
	socks5CmdConnect     = 0x01
	socks5NoAuth         = 0x00
	socks5UserPass       = 0x02
	socks5AtypeIPv4      = 0x01
	socks5AtypeDomain    = 0x03
	socks5AtypeIPv6      = 0x04
	socks5ReplySucceeded = 0x00
)

// socks5Auth 执行 SOCKS5 用户名/密码认证（RFC 1929）
func socks5Auth(conn net.Conn, user, password string) error {
	if len(user) > 255 || len(password) > 255 {
		return fmt.Errorf("SOCKS5 用户名或密码过长")
	}
	req := []byte{0x01, byte(len(user))}
	req = append(req, []byte(user)...)
	req = append(req, byte(len(password)))
	req = append(req, []byte(password)...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 认证失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("读取 SOCKS5 认证响应失败: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 认证被拒绝")
	}
	return nil
}

// basicAuth 生成 HTTP Basic 认证头
func basicAuth(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}

// newProxyDialer 解析代理 URL 并构造 dialer。
// 支持: http://host:port、https://host:port、socks5://[user:pass@]host:port
func newProxyDialer(proxyURL string, timeout time.Duration) (fasthttp.DialFunc, error) {
	if proxyURL == "" {
		return nil, nil
	}
	if !strings.Contains(proxyURL, "://") {
		proxyURL = "http://" + proxyURL
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("无效的代理地址: %s", proxyURL)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("不支持的代理协议: %s（支持 http / socks5）", u.Scheme)
	}

	addr := u.Host
	if !strings.Contains(addr, ":") {
		if scheme == "http" {
			addr += ":8080"
		} else {
			addr += ":1080"
		}
	}

	password, _ := u.User.Password()
	dialer := &proxyDialer{
		addr:     addr,
		scheme:   scheme,
		user:     u.User.Username(),
		password: password,
		timeout:  timeout,
	}
	if dialer.timeout <= 0 {
		dialer.timeout = 5 * time.Second
	}
	return dialer.Dial, nil
}
