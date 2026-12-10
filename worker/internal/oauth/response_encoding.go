package oauth

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/imroc/req/v3"
)

// The slot CLI's OAuth shim asks for "gzip, compress, deflate, br" and decodes
// the answer itself, so the worker must too. req/v3 only auto-decodes gzip and
// only when it added Accept-Encoding; these requests set it, so nothing is
// decoded for us. EnableResponseDecoding decodes the codings the CLI's own
// client understands and leaves any other coding on the response untouched, so
// callers can report it instead of parsing compressed bytes as JSON.

// EncodingError reports a response whose Content-Encoding we cannot decode.
type EncodingError struct {
	Status   int
	Encoding string
}

func (e *EncodingError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("response uses unsupported content encoding %q (HTTP %d)", e.Encoding, e.Status)
}

// ResponseEncoding is the response's Content-Encoding as one lower-case value.
func ResponseEncoding(headers http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(headers.Values("Content-Encoding"), ",")))
}

// IsIdentityEncoding reports whether the body still needs no decoding: either
// nothing was encoded, or EnableResponseDecoding already decoded it.
func IsIdentityEncoding(headers http.Header) bool {
	encoding := ResponseEncoding(headers)
	return encoding == "" || encoding == "identity"
}

// EnableResponseDecoding wraps a req/v3 client's transport so response bodies
// are decoded before callers see them.
func EnableResponseDecoding(client *req.Client) *req.Client {
	client.DisableAutoDecompress() // keep Content-Encoding so we can classify it
	client.GetTransport().WrapRoundTripFunc(func(next http.RoundTripper) req.HttpRoundTripFunc {
		return func(request *http.Request) (*http.Response, error) {
			response, err := next.RoundTrip(request)
			if err != nil {
				return nil, err
			}
			decodeResponseBody(response)
			return response, nil
		}
	})
	return client
}

type decodedBody struct {
	io.Reader
	closeRaw     func() error
	closeDecoder func() error
}

func (body decodedBody) Close() error {
	if body.closeDecoder == nil {
		return body.closeRaw()
	}
	return errors.Join(body.closeDecoder(), body.closeRaw())
}

// failedBody surfaces a decode failure on Read, after the status is known: a
// broken body on a 2xx token exchange means the grant may already be spent.
type failedBody struct {
	err error
	raw io.ReadCloser
}

func (body failedBody) Read([]byte) (int, error) { return 0, body.err }
func (body failedBody) Close() error             { return body.raw.Close() }

func decodeResponseBody(response *http.Response) {
	raw := response.Body
	if raw == nil || raw == http.NoBody {
		return
	}
	var reader io.Reader
	var closeDecoder func() error
	switch ResponseEncoding(response.Header) {
	case "", "identity":
		return
	case "gzip", "x-gzip":
		decoder, err := gzip.NewReader(raw)
		if err != nil {
			response.Body = failedBody{err: fmt.Errorf("decode gzip response: %w", err), raw: raw}
			return
		}
		reader, closeDecoder = decoder, decoder.Close
	case "deflate":
		// The CLI's shim reads zlib first and falls back to raw deflate; pick by
		// header so neither form loses bytes.
		reader = newDeflateReader(raw)
	case "br":
		reader = brotli.NewReader(raw)
	default:
		// Leave the body and its header in place: the caller reports the coding.
		return
	}
	response.Body = decodedBody{Reader: reader, closeRaw: raw.Close, closeDecoder: closeDecoder}
	response.Header.Del("Content-Encoding")
	response.Header.Del("Content-Length")
	response.ContentLength = -1
	response.Uncompressed = true
}

func newDeflateReader(raw io.Reader) io.ReadCloser {
	buffered := bufio.NewReader(raw)
	if head, err := buffered.Peek(2); err == nil && isZlibHeader(head) {
		if decoder, zerr := zlib.NewReader(buffered); zerr == nil {
			return decoder
		}
	}
	return flate.NewReader(buffered)
}

func isZlibHeader(head []byte) bool {
	if len(head) < 2 {
		return false
	}
	return head[0]&0x0f == 8 && (uint16(head[0])<<8|uint16(head[1]))%31 == 0
}
