package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"

	"github.com/imroc/req/v3"
)

// The slot account's official Claude Code client (2.1.337) sends every OAuth
// request through a small axios-shaped shim that keeps the CLI's own header
// order on Bun's HTTP/1.1 stack. Captured on Linux from the published
// claude-code 2.1.337 build with a fake grant, so the worker can send what the
// account's own client sends instead of inventing headers.
//
//	POST /v1/oauth/token
//	Accept: application/json, text/plain, */*
//	Content-Type: application/json
//	User-Agent: axios/1.15.2
//	Content-Length: 231
//	Accept-Encoding: gzip, compress, deflate, br
//	Host: platform.claude.com
//	Connection: keep-alive
//
//	GET /api/oauth/profile
//	Accept: application/json, text/plain, */*
//	Content-Type: application/json
//	User-Agent: claude-code/2.1.337
//	Authorization: Bearer …
//	Cache-Control: no-cache
//	Accept-Encoding: gzip, compress, deflate, br
//	Host: api.anthropic.com
//	Connection: keep-alive
//
//	GET /api/oauth/usage
//	Accept: application/json, text/plain, */*
//	Content-Type: application/json
//	User-Agent: claude-cli/2.1.337 (external, cli)
//	Authorization: Bearer …
//	anthropic-beta: oauth-2025-04-20
//	Accept-Encoding: gzip, compress, deflate, br
//	Host: api.anthropic.com
//	Connection: keep-alive
//
// The refresh carries the shim's own User-Agent because that call goes through
// plain axios without the CLI user agent, and it never sends a beta. The beta
// is a lower-case field name on the wire; the shim writes it that way.
const (
	// CLIAxiosUserAgent is the shim's default User-Agent (axios 1.15.2).
	CLIAxiosUserAgent = "axios/1.15.2"
	// CLIAccept is the shim's default Accept.
	CLIAccept = "application/json, text/plain, */*"
	// CLIAcceptEncoding is Bun's node:http Accept-Encoding (brotli is built in).
	CLIAcceptEncoding = "gzip, compress, deflate, br"
	// CLIOAuthBeta is the beta the CLI sends on OAuth reads.
	CLIOAuthBeta = "oauth-2025-04-20"
)

// DefaultRefreshScopes is CLAUDE_AI_OAUTH_SCOPES in 2.1.337: the scope set a
// claude.ai subscriber token asks for on refresh even when it holds fewer.
var DefaultRefreshScopes = []string{
	"user:profile",
	"user:inference",
	"user:sessions:claude_code",
	"user:mcp_servers",
	"user:file_upload",
	"user:plugins",
}

// CLIHeader is one request header in wire order.
type CLIHeader struct {
	Name  string
	Value string
}

// HeaderOrder is the header sequence of one captured CLI request kind. req/v3
// writes headers in exactly this order and skips names the request lacks.
type HeaderOrder []string

// OrderRead is a CLI OAuth GET (usage, profile, and the reset reads).
var OrderRead = HeaderOrder{
	"accept",
	"content-type",
	"user-agent",
	"authorization",
	"anthropic-beta",
	"cache-control",
	"accept-encoding",
	"host",
	"connection",
}

// OrderWrite is a CLI OAuth POST that carries a JSON body written by the same
// client (reset redeem). The CLI puts Content-Length after the caller headers.
var OrderWrite = HeaderOrder{
	"accept",
	"content-type",
	"user-agent",
	"authorization",
	"anthropic-beta",
	"cache-control",
	"content-length",
	"accept-encoding",
	"host",
	"connection",
}

// OrderRefresh is the token exchange: the axios shim puts Content-Length right
// after User-Agent and sends no Authorization and no beta.
var OrderRefresh = HeaderOrder{
	"accept",
	"content-type",
	"user-agent",
	"content-length",
	"accept-encoding",
	"host",
	"connection",
}

// refreshScope mirrors checkAndRefreshOAuthTokenIfNeeded in 2.1.337. A
// claude.ai subscriber token (it carries user:inference, or recorded no scopes)
// asks for the default set widened by any project or privacy scopes the token
// already holds; any other token asks for exactly what it holds.
func refreshScope(scopes []string) string {
	has := func(want string) bool {
		for _, scope := range scopes {
			if scope == want {
				return true
			}
		}
		return false
	}
	if has("user:inference") || len(scopes) == 0 {
		requested := append([]string(nil), DefaultRefreshScopes...)
		for _, extra := range []string{"user:projects:read", "user:projects:write", "user:privacy_consents:write"} {
			if has(extra) {
				requested = append(requested, extra)
			}
		}
		return strings.Join(requested, " ")
	}
	return strings.Join(scopes, " ")
}

// refreshRequestBody keeps the CLI's JSON key order (Go maps would sort it).
type refreshRequestBody struct {
	GrantType    string `json:"grant_type"`
	RefreshToken string `json:"refresh_token"`
	ClientID     string `json:"client_id"`
	Scope        string `json:"scope"`
}

func marshalCLIJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false) // JSON.stringify does not escape <, > or &
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// NewCLIRequest builds an OAuth request with the CLI's Content-Type,
// Accept-Encoding, keep-alive and Content-Length already applied. Callers then
// pass the shape and the headers that vary (user agent, auth, beta) to
// ApplyCLIWireHeaders.
func NewCLIRequest(ctx context.Context, method, url string, body []byte) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	request, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", CLIAccept)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Encoding", CLIAcceptEncoding)
	request.Header.Set("Connection", "keep-alive")
	if body != nil {
		request.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return request, nil
}

// ApplyCLIWireHeaders writes headers in the given CLI order and asks req/v3's
// transport to keep it. Names are written as given rather than canonicalized:
// the CLI's OAuth beta is lower-case on the wire. Values in headers replace
// whatever NewCLIRequest set under the same name.
func ApplyCLIWireHeaders(request *http.Request, order HeaderOrder, headers ...CLIHeader) {
	for _, item := range headers {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			continue
		}
		request.Header.Del(textproto.CanonicalMIMEHeaderKey(name))
		request.Header[name] = []string{item.Value}
	}
	request.Header[req.HeaderOderKey] = append([]string(nil), order...)
}
