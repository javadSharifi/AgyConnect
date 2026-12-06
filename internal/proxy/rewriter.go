package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	// MaxRewriteBody caps buffered request/response bodies during MITM rewriting (10 MiB).
	MaxRewriteBody = 10 * 1024 * 1024
	// RewritePath is the primary CloudCode API endpoint rewritten by the MITM proxy.
	RewritePath = "/v1internal:loadCodeAssist"
)

// ErrBodyTooLarge is returned when a buffered body exceeds MaxRewriteBody.
var ErrBodyTooLarge = errors.New("body exceeds MaxRewriteBody")

// DefaultInterceptHosts lists the CloudCode hosts decrypted by the selective MITM proxy.
var DefaultInterceptHosts = map[string]bool{
	"daily-cloudcode-pa.googleapis.com":    true,
	"cloudcode-pa.googleapis.com":          true,
	"autopush-cloudcode-pa.googleapis.com": true,
}

// ShouldRewrite reports whether (host, reqPath) targets a default intercepted CloudCode loadCodeAssist endpoint.
func ShouldRewrite(host, reqPath string) bool {
	return ShouldRewriteForHosts(host, reqPath, DefaultInterceptHosts)
}

// ShouldRewriteForHosts reports whether (host, reqPath) matches hosts and the loadCodeAssist path.
func ShouldRewriteForHosts(host, reqPath string, hosts map[string]bool) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !hosts[norm] {
		return false
	}
	return reqPath == RewritePath || strings.HasSuffix(reqPath, ":loadCodeAssist")
}

// RewriteResponse strips ineligibleTiers / ineligible_tiers from JSON loadCodeAssist responses,
// handling gzip, deflate (zlib or raw), and identity encodings.
func RewriteResponse(resp *http.Response, reqMethod string, clientAcceptsGzip, clientAcceptsDeflate bool) ([]byte, http.Header, error) {
	hdr := resp.Header.Clone()
	hdr.Del("Transfer-Encoding")
	hdr.Del("Content-Length")
	hdr.Set("Connection", "close")

	if strings.EqualFold(reqMethod, http.MethodHead) || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil, hdr, nil
	}

	raw, err := readCappedBody(resp.Body, MaxRewriteBody)
	if err != nil {
		return nil, hdr, err
	}
	if resp.StatusCode != http.StatusOK || len(raw) == 0 {
		hdr.Set("Content-Length", strconv.Itoa(len(raw)))
		return raw, hdr, nil
	}

	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	plain, knownEnc, err := decompressBody(raw, enc)
	if err != nil {
		return nil, hdr, fmt.Errorf("decompress %q body: %w", enc, err)
	}
	if !knownEnc {
		hdr.Set("Content-Length", strconv.Itoa(len(raw)))
		return raw, hdr, nil
	}

	rewritten, modified := stripIneligibleTiers(plain)
	out := plain
	if modified {
		out = rewritten
	}

	if clientAcceptsGzip && (enc == "gzip" || enc == "x-gzip") {
		gz, err := compressGzip(out)
		if err != nil {
			return nil, hdr, err
		}
		hdr.Set("Content-Encoding", "gzip")
		hdr.Set("Content-Length", strconv.Itoa(len(gz)))
		return gz, hdr, nil
	}
	if clientAcceptsDeflate && enc == "deflate" {
		zl, err := compressZlib(out)
		if err != nil {
			return nil, hdr, err
		}
		hdr.Set("Content-Encoding", "deflate")
		hdr.Set("Content-Length", strconv.Itoa(len(zl)))
		return zl, hdr, nil
	}

	hdr.Del("Content-Encoding")
	hdr.Set("Content-Length", strconv.Itoa(len(out)))
	return out, hdr, nil
}

func readCappedBody(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrBodyTooLarge
	}
	return data, nil
}

func decompressBody(raw []byte, enc string) ([]byte, bool, error) {
	switch enc {
	case "", "identity":
		return raw, true, nil
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, true, err
		}
		defer gr.Close()
		out, err := readCappedBody(gr, MaxRewriteBody)
		return out, true, err
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer zr.Close()
			out, rErr := readCappedBody(zr, MaxRewriteBody)
			if rErr == nil {
				return out, true, nil
			}
		}
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		out, err := readCappedBody(fr, MaxRewriteBody)
		return out, true, err
	default:
		return raw, false, nil
	}
}

func stripIneligibleTiers(plain []byte) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(plain, &obj); err != nil || obj == nil {
		return plain, false
	}
	_, hasCamel := obj["ineligibleTiers"]
	_, hasSnake := obj["ineligible_tiers"]
	if !hasCamel && !hasSnake {
		return plain, false
	}
	delete(obj, "ineligibleTiers")
	delete(obj, "ineligible_tiers")
	out, err := json.Marshal(obj)
	if err != nil {
		return plain, false
	}
	return out, true
}

func compressGzip(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func compressZlib(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
