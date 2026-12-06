package transport

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipeRelay copies bytes both ways between a and b until either side closes.
func pipeRelay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(b, a) }()
	go func() { defer wg.Done(); _, _ = io.Copy(a, b) }()
	wg.Wait()
}

func TestDialTunnelDirect(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		_, _ = conn.Write([]byte("pong:" + string(buf[:n])))
	}()

	u := &url.URL{Scheme: "http", Host: backend.Addr().String()}
	tun, err := DialTunnel(context.Background(), u, func(*http.Request) (*url.URL, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Conn.Close()
	if tun.Proxy != nil {
		t.Fatalf("direct dial reported proxy %v", tun.Proxy)
	}
	_ = tun.Conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := tun.Conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := tun.Conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "pong:ping" {
		t.Fatalf("direct relay got %q", got)
	}
}

func TestDialTunnelConnectProxy(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendGot := make(chan string, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 128)
		n, _ := conn.Read(buf)
		backendGot <- string(buf[:n])
		_, _ = conn.Write([]byte("backend-pong"))
		// Keep the conn open long enough for the client to read.
		time.Sleep(200 * time.Millisecond)
	}()

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	var (
		mu          sync.Mutex
		connectLine string
		proxyAuth   string
		connectHost string
	)
	go func() {
		pc, err := proxy.Accept()
		if err != nil {
			return
		}
		defer pc.Close()
		br := bufio.NewReader(pc)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		mu.Lock()
		connectLine = strings.TrimRight(line, "\r\n")
		connectHost = strings.SplitN(connectLine, " ", 3)[1]
		mu.Unlock()
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if h == "\r\n" || h == "\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
				mu.Lock()
				proxyAuth = strings.TrimSpace(strings.SplitN(h, ":", 2)[1])
				mu.Unlock()
			}
		}
		_, _ = pc.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		bc, err := net.Dial("tcp", backend.Addr().String())
		if err != nil {
			return
		}
		defer bc.Close()
		// Replay any buffered CONNECT-reader bytes (none expected here) by
		// splicing br into the relay via a reader wrapper.
		go func() { _, _ = io.Copy(bc, br) }()
		_, _ = io.Copy(pc, bc)
	}()

	proxyURL := &url.URL{
		Scheme: "http", Host: proxy.Addr().String(),
		User: url.UserPassword("node", "secret"),
	}
	u := &url.URL{Scheme: "https", Host: backend.Addr().String()}
	tun, err := DialTunnel(context.Background(), u, func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Conn.Close()
	if tun.Proxy != proxyURL {
		t.Fatal("tunnel did not report the proxy URL")
	}
	_ = tun.Conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := tun.Conn.Write([]byte("tunnel-ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-backendGot:
		if got != "tunnel-ping" {
			t.Fatalf("backend received %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backend never received tunneled bytes")
	}
	buf := make([]byte, 64)
	n, err := tun.Conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "backend-pong" {
		t.Fatalf("client got %q", string(buf[:n]))
	}

	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(connectLine, "CONNECT "+backend.Addr().String()+" HTTP/1.1") {
		t.Fatalf("CONNECT line = %q", connectLine)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("node:secret"))
	if proxyAuth != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", proxyAuth, wantAuth)
	}
	if connectHost != backend.Addr().String() {
		t.Fatalf("CONNECT host %q", connectHost)
	}
}

func TestDialTunnelConnectRejected(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		pc, err := proxy.Accept()
		if err != nil {
			return
		}
		defer pc.Close()
		br := bufio.NewReader(pc)
		_, _ = br.ReadString('\n')
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" || h == "\n" {
				break
			}
		}
		_, _ = pc.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	}()
	proxyURL := &url.URL{Scheme: "http", Host: proxy.Addr().String()}
	u := &url.URL{Scheme: "https", Host: "gateway.example:443"}
	_, err = DialTunnel(context.Background(), u, func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected CONNECT 403 error, got %v", err)
	}
}

func TestDialTunnelResolverError(t *testing.T) {
	u := &url.URL{Scheme: "https", Host: "gateway.example:443"}
	_, err := DialTunnel(context.Background(), u, func(*http.Request) (*url.URL, error) {
		return nil, io.ErrUnexpectedEOF
	})
	if err == nil || !strings.Contains(err.Error(), "proxy resolution") {
		t.Fatalf("expected wrapped resolver error, got %v", err)
	}
}

func TestCanonicalAuthorityDefaultPorts(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"https://gateway.example/node/v1/terminal-bridge", "gateway.example:443"},
		{"http://127.0.0.1:18080/x", "127.0.0.1:18080"},
		{"http://localhost/x", "localhost:80"},
		{"https://[::1]/x", "[::1]:443"},
		{"http://[::1]:8080/x", "[::1]:8080"},
		{"http://proxy.local:18118", "proxy.local:18118"},
	} {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalAuthority(u); got != tc.want {
			t.Errorf("canonicalAuthority(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
