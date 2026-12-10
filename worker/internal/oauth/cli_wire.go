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

// The slot account's official Claude Code client (2.1.337 / Bun 1.3.14) sends
// OAuth requests through its bundled axios (1.15.0) on Bun's HTTP/1.1 stack.
// Captured on Linux from the shipped cli-node, so the worker can send what the
// account's own client sends instead of inventing headers. Bun writes the
// request headers in ASCII order of their names and appends Connection, Host
// and finally Content-Length:
//
//	POST /v1/oauth/token
//	Accept: application/json, text/plain, */*
//	Accept-Encoding: gzip, compress, deflate, br
//	Content-Type: application/json
//	User-Agent: axios/1.15.0
//	Connection: keep-alive
//	Host: platform.claude.com
//	Content-Length: 218
//
//	GET /api/oauth/profile
//	Accept: application/json, text/plain, */*
//	Accept-Encoding: gzip, compress, deflate, br
//	Authorization: Bearer …
//	Content-Type: application/json
//	User-Agent: axios/1.15.0
//	Connection: keep-alive
//	Host: api.anthropic.com
//
//	GET /api/oauth/usage
//	Accept: application/json, text/plain, */*
//	Accept-Encoding: gzip, compress, deflate, br
//	Authorization: Bearer …
//	Content-Type: application/json
//	User-Agent: claude-code/2.1.337
//	anthropic-beta: oauth-2025-04-20
//	Connection: keep-alive
//	Host: api.anthropic.com
//
// The refresh and profile calls are plain axios (refreshOAuthToken and
// getOauthProfileFromOauthToken set only Content-Type, and Content-Type plus
// Authorization), so their UA is the adapter's own "axios/<bundled version>".
// The usage call sets User-Agent: getClaudeCodeUserAgent() explicitly. The
// beta is a lower-case field name on the wire; axios writes it as given.
// Only configureGlobalAgents sets a claude-cli UA on axios, and the native
// slot loop (CLAUDE_CODE_NATIVE_SLOTS) runs before that init, so these calls
// keep the axios default.
const (
	// CLIAxiosUserAgent is the bundled axios's own User-Agent (axios 1.15.0).
	CLIAxiosUserAgent = "axios/1.15.0"
	// CLIAccept is the bundled axios's default Accept.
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
}

// CLIHeader is one request header in wire order.
type CLIHeader struct {
	Name  string
	Value string
}

// HeaderOrder is the header sequence of one captured CLI request kind. req/v3
// writes headers in exactly this order and skips names the request lacks.
type HeaderOrder []string

// OrderRead is a CLI OAuth GET (usage, profile, and the reset reads). Bun writes
// the caller's headers in ASCII order, then Connection and Host.
var OrderRead = HeaderOrder{
	"accept",
	"accept-encoding",
	"authorization",
	"content-type",
	"user-agent",
	"anthropic-beta",
	"x-app",
	"connection",
	"host",
}

// OrderWrite is a CLI OAuth POST that carries a JSON body written by the same
// client (reset redeem). Bun appends Content-Length after Host.
var OrderWrite = HeaderOrder{
	"accept",
	"accept-encoding",
	"authorization",
	"content-type",
	"user-agent",
	"anthropic-beta",
	"x-app",
	"connection",
	"host",
	"content-length",
}

// OrderRefresh is the token exchange: plain axios, so no Authorization, beta or
// x-app, and Content-Length after Host.
var OrderRefresh = HeaderOrder{
	"accept",
	"accept-encoding",
	"content-type",
	"user-agent",
	"connection",
	"host",
	"content-length",
}

// refreshScope mirrors refreshOAuthToken in 2.1.337: checkAndRefreshOAuthToken-
// IfNeeded passes the token's scopes only when it is not a claude.ai subscriber
// (it has no user:inference); a subscriber asks for CLAUDE_AI_OAUTH_SCOPES.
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
		return strings.Join(DefaultRefreshScopes, " ")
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
