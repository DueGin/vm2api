package oauth

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imroc/req/v3"
)

// captureWire sends one request through a req/v3 client (the only transport that
// honours req.HeaderOderKey, and the one production uses) and returns the raw
// request head and body exactly as they went on the wire.
func captureWire(t *testing.T, send func(client *http.Client, base string) error) (string, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type captured struct {
		raw  string
		host string
	}
	result := make(chan captured, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		var raw strings.Builder
		length := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			raw.WriteString(line)
			if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
				length, _ = strconv.Atoi(strings.TrimSpace(value))
			}
			if line == "\r\n" {
				break
			}
		}
		if length > 0 {
			body := make([]byte, length)
			if _, err := io.ReadFull(reader, body); err == nil {
				raw.Write(body)
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		result <- captured{raw: raw.String(), host: listener.Addr().String()}
	}()
	if err := send(req.C().GetClient(), "http://"+listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	got := <-result
	return got.raw, got.host
}

// wireHead joins the request line and headers with CRLF and ends the head.
func wireHead(lines ...string) string {
	return strings.Join(lines, "\r\n") + "\r\n\r\n"
}

// The captured refresh head from claude-code 2.1.337's axios shim. Content-Length
// sits between User-Agent and Accept-Encoding, and there is no beta and no
// anthropic-version.
func TestRefreshWireMatchesCapturedCLI(t *testing.T) {
	body, err := marshalCLIJSON(refreshRequestBody{
		GrantType:    "refresh_token",
		RefreshToken: "sk-ant-ort01-fixture",
		ClientID:     DefaultClientID,
		Scope:        refreshScope([]string{"user:inference"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, host := captureWire(t, func(client *http.Client, base string) error {
		request, err := NewCLIRequest(nil, http.MethodPost, base+"/v1/oauth/token", body)
		if err != nil {
			return err
		}
		ApplyCLIWireHeaders(request, OrderRefresh, CLIHeader{"User-Agent", CLIAxiosUserAgent})
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		return response.Body.Close()
	})
	want := wireHead(
		"POST /v1/oauth/token HTTP/1.1",
		"Accept: application/json, text/plain, */*",
		"Content-Type: application/json",
		"User-Agent: axios/1.15.2",
		"Content-Length: 231",
		"Accept-Encoding: gzip, compress, deflate, br",
		"Host: "+host,
		"Connection: keep-alive",
	) + string(body)
	if raw != want {
		t.Fatalf("refresh wire:\n%s\nwant:\n%s", raw, want)
	}
}

func TestUsageWireMatchesCapturedCLI(t *testing.T) {
	raw, host := captureWire(t, func(client *http.Client, base string) error {
		request, err := NewCLIRequest(nil, http.MethodGet, base+"/api/oauth/usage", nil)
		if err != nil {
			return err
		}
		ApplyCLIWireHeaders(request, OrderRead,
			CLIHeader{"User-Agent", "claude-cli/2.1.337 (external, cli)"},
			CLIHeader{"anthropic-beta", CLIOAuthBeta},
			CLIHeader{"Authorization", "Bearer sk-ant-oat01-fixture"},
		)
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		return response.Body.Close()
	})
	want := wireHead(
		"GET /api/oauth/usage HTTP/1.1",
		"Accept: application/json, text/plain, */*",
		"Content-Type: application/json",
		"User-Agent: claude-cli/2.1.337 (external, cli)",
		"Authorization: Bearer sk-ant-oat01-fixture",
		"anthropic-beta: oauth-2025-04-20",
		"Accept-Encoding: gzip, compress, deflate, br",
		"Host: "+host,
		"Connection: keep-alive",
	)
	if raw != want {
		t.Fatalf("usage wire:\n%s\nwant:\n%s", raw, want)
	}
}

func TestProfileWireMatchesCapturedCLI(t *testing.T) {
	raw, host := captureWire(t, func(client *http.Client, base string) error {
		request, err := NewCLIRequest(nil, http.MethodGet, base+"/api/oauth/profile", nil)
		if err != nil {
			return err
		}
		ApplyCLIWireHeaders(request, OrderRead,
			CLIHeader{"User-Agent", "claude-code/2.1.337"},
			CLIHeader{"Cache-Control", "no-cache"},
			CLIHeader{"Authorization", "Bearer sk-ant-oat01-fixture"},
		)
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		return response.Body.Close()
	})
	want := wireHead(
		"GET /api/oauth/profile HTTP/1.1",
		"Accept: application/json, text/plain, */*",
		"Content-Type: application/json",
		"User-Agent: claude-code/2.1.337",
		"Authorization: Bearer sk-ant-oat01-fixture",
		"Cache-Control: no-cache",
		"Accept-Encoding: gzip, compress, deflate, br",
		"Host: "+host,
		"Connection: keep-alive",
	)
	if raw != want {
		t.Fatalf("profile wire:\n%s\nwant:\n%s", raw, want)
	}
}

func TestRefreshScopeMatchesCLI(t *testing.T) {
	defaults := "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins"
	cases := []struct {
		name   string
		scopes []string
		want   string
	}{
		{"subscriber", []string{"user:inference"}, defaults},
		{"no recorded scopes", nil, defaults},
		{"subscriber with projects", []string{"user:inference", "user:projects:read"}, defaults + " user:projects:read"},
		{"subscriber with privacy", []string{"user:inference", "user:privacy_consents:write"}, defaults + " user:privacy_consents:write"},
		{"non-subscriber keeps its own", []string{"user:sessions:claude_code"}, "user:sessions:claude_code"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := refreshScope(testCase.scopes); got != testCase.want {
				t.Fatalf("scope = %q, want %q", got, testCase.want)
			}
		})
	}
}
