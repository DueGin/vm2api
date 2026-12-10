package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dofastted/kin-gateway/worker/internal/credential"
)

// A 2xx whose body is lost, tokenless or unreadably coded must be told apart,
// and none of them may be retried with the same (possibly spent) token.
func TestRefreshDistinguishesLostBodies(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		encoding string
		body     string
		wantCode string
		wantText string
	}{
		{"empty 200", http.StatusOK, "", "", CodeOutcomeUnknown, "body is empty"},
		{"200 without access token", http.StatusOK, "", `{"refresh_token":"refresh-2"}`, CodeOutcomeUnknown, "no access_token"},
		{"200 with undecodable coding", http.StatusOK, "compress", "opaque", CodeOutcomeUnknown, "unsupported content encoding"},
		{"429 with undecodable coding", http.StatusTooManyRequests, "compress", "opaque", "unsupported_content_encoding", "unsupported content encoding"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if testCase.encoding != "" {
					writer.Header().Set("Content-Encoding", testCase.encoding)
				}
				writer.WriteHeader(testCase.status)
				_, _ = writer.Write([]byte(testCase.body))
			}))
			defer server.Close()
			store := credential.NewStore(filepath.Join(t.TempDir(), "credentials.json"))
			if _, err := store.Save(credential.Credential{
				AccessToken:  "access-old",
				RefreshToken: "refresh-fixture",
				ExpiresAt:    time.Now().Add(-time.Minute).UnixMilli(),
			}, nil); err != nil {
				t.Fatal(err)
			}
			refresher := &Refresher{Store: store, Client: server.Client(), TokenURL: server.URL, MaxTries: 1}
			_, err := refresher.Ensure(context.Background(), false)
			var refreshErr *RefreshError
			if !errors.As(err, &refreshErr) {
				t.Fatalf("err = %v, want *RefreshError", err)
			}
			if refreshErr.Code != testCase.wantCode || !strings.Contains(refreshErr.Message, testCase.wantText) {
				t.Fatalf("code=%q message=%q, want %q containing %q", refreshErr.Code, refreshErr.Message, testCase.wantCode, testCase.wantText)
			}
			if testCase.status == http.StatusTooManyRequests && !refreshErr.Retryable {
				t.Fatal("a 429 with an undecodable body must stay retryable")
			}
			if testCase.status == http.StatusOK && refreshErr.Retryable {
				t.Fatal("a lost 200 answer must never be retried with the same token")
			}
		})
	}
}
