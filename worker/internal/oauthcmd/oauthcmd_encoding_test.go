package oauthcmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dofastted/kin-gateway/worker/internal/credential"
)

// The panel has to see why a read failed: an unsupported coding is its own
// code, not a generic transport error.
func TestUnsupportedEncodingReachesThePanel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Encoding", "compress")
		_, _ = writer.Write([]byte("opaque"))
	}))
	defer server.Close()
	configPath, credPath := testConfig(t, server.URL, server.URL+"/oauth/token", nil)
	saveCredential(t, credPath, credential.Credential{AccessToken: "access-live", ExpiresAt: time.Now().Add(time.Hour).UnixMilli()})
	var output bytes.Buffer
	if code := Run([]string{"usage", "--config", configPath}, strings.NewReader(""), &output); code != 0 {
		t.Fatalf("exit code = %d, output = %s", code, output.String())
	}
	var envelope responseEnvelope
	decodeOutput(t, &output, &envelope)
	if envelope.OK {
		t.Fatalf("envelope = %+v", envelope)
	}
	body, _ := envelope.Body.(map[string]any)
	errorBody, _ := body["error"].(map[string]any)
	if errorBody["code"] != "unsupported_content_encoding" {
		t.Fatalf("error = %#v", body["error"])
	}
}
