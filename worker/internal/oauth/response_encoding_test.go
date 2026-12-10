package oauth

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/imroc/req/v3"
)

func TestEnableResponseDecoding(t *testing.T) {
	payload := []byte(`{"access_token":"access-fixture","scope":"user:inference"}`)
	cases := []struct {
		name        string
		encoding    string
		encode      func(io.Writer, []byte) error
		unsupported bool
	}{
		{"identity", "", nil, false},
		{"gzip", "gzip", func(writer io.Writer, value []byte) error {
			compressor := gzip.NewWriter(writer)
			if _, err := compressor.Write(value); err != nil {
				return err
			}
			return compressor.Close()
		}, false},
		{"deflate zlib", "deflate", func(writer io.Writer, value []byte) error {
			compressor := zlib.NewWriter(writer)
			if _, err := compressor.Write(value); err != nil {
				return err
			}
			return compressor.Close()
		}, false},
		{"deflate raw", "deflate", func(writer io.Writer, value []byte) error {
			compressor, err := flate.NewWriter(writer, flate.DefaultCompression)
			if err != nil {
				return err
			}
			if _, err := compressor.Write(value); err != nil {
				return err
			}
			return compressor.Close()
		}, false},
		{"brotli", "br", func(writer io.Writer, value []byte) error {
			compressor := brotli.NewWriter(writer)
			if _, err := compressor.Write(value); err != nil {
				return err
			}
			return compressor.Close()
		}, false},
		{"compress is not decoded", "compress", func(writer io.Writer, value []byte) error {
			_, err := writer.Write(value)
			return err
		}, true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				var body bytes.Buffer
				if testCase.encode != nil {
					if err := testCase.encode(&body, payload); err != nil {
						t.Errorf("encode: %v", err)
					}
				} else {
					body.Write(payload)
				}
				if testCase.encoding != "" {
					writer.Header().Set("Content-Encoding", testCase.encoding)
				}
				writer.Header().Set("Content-Type", "application/json")
				writer.Header().Set("Content-Length", strconv.Itoa(body.Len()))
				_, _ = writer.Write(body.Bytes())
			}))
			defer server.Close()
			client := EnableResponseDecoding(req.C()).GetClient()
			response, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			decoded, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if testCase.unsupported {
				// The coding stays on the response so the caller can name it.
				if IsIdentityEncoding(response.Header) {
					t.Fatal("unsupported coding must remain visible")
				}
				if !bytes.Equal(decoded, payload) {
					t.Fatalf("body = %q, want the raw bytes", decoded)
				}
				return
			}
			if !IsIdentityEncoding(response.Header) {
				t.Fatalf("content-encoding = %q after decoding", ResponseEncoding(response.Header))
			}
			if !bytes.Equal(decoded, payload) {
				t.Fatalf("body = %q", decoded)
			}
			if response.Uncompressed != (testCase.encoding != "") {
				t.Fatalf("uncompressed = %v with encoding %q", response.Uncompressed, testCase.encoding)
			}
			if response.ContentLength != -1 && testCase.encoding != "" {
				t.Fatalf("content-length = %d, want -1", response.ContentLength)
			}
		})
	}
}

func TestEnableResponseDecodingSurfacesBrokenBodyOnRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Encoding", "gzip")
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte("not gzip at all"))
	}))
	defer server.Close()
	client := EnableResponseDecoding(req.C()).GetClient()
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("a broken gzip body must fail on read, not be parsed as JSON")
	}
}
