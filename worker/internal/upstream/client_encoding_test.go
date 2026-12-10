package upstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/andybalholm/brotli"
	kinoauth "github.com/dofastted/kin-gateway/worker/internal/oauth"
	"github.com/imroc/req/v3"
)

func TestCLIRequestReportsUnsupportedEncoding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Encoding", "compress")
		_, _ = writer.Write([]byte("opaque"))
	}))
	defer server.Close()
	client := cliTestClient(t, server.Client(), server.URL)
	_, err := client.CLIRequest(context.Background(), http.MethodGet, "/api/oauth/usage", nil, kinoauth.OrderRead)
	var encodingErr *kinoauth.EncodingError
	if !errors.As(err, &encodingErr) {
		t.Fatalf("err = %v, want *EncodingError", err)
	}
	if encodingErr.Encoding != "compress" || encodingErr.Status != http.StatusOK {
		t.Fatalf("encoding error = %#v", encodingErr)
	}
}

func TestCLIRequestDecodesBrotliAnswers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var buffer bytes.Buffer
		compressor := brotli.NewWriter(&buffer)
		_, _ = compressor.Write([]byte(`{"five_hour":{"utilization":1}}`))
		_ = compressor.Close()
		writer.Header().Set("Content-Encoding", "br")
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(buffer.Bytes())
	}))
	defer server.Close()
	client := cliTestClient(t, kinoauth.EnableResponseDecoding(req.C()).GetClient(), server.URL)
	response, err := client.CLIRequest(context.Background(), http.MethodGet, "/api/oauth/usage", nil, kinoauth.OrderRead)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"five_hour":{"utilization":1}}` {
		t.Fatalf("body = %s", body)
	}
}
