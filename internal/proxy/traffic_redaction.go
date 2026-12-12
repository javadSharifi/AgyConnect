package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const trafficRedacted = "[REDACTED]"

var (
	sensitiveHeaderNames = map[string]bool{
		"authorization":       true,
		"proxy-authorization": true,
		"cookie":              true,
		"set-cookie":          true,
		"x-api-key":           true,
		"x-goog-api-key":      true,
		"x-agy-token":         true,
		"referer":             true,
		"location":            true,
		"content-location":    true,
		"link":                true,
		"refresh":             true,
	}
	bearerTokenRe       = regexp.MustCompile(`(?i)\b(ya29\.[A-Za-z0-9._-]+|1//[A-Za-z0-9._-]+|GOCSPX-[A-Za-z0-9_-]+)\b`)
	urlEncodedTokenRe   = regexp.MustCompile(`(?i)\b(1%2F%2F[A-Za-z0-9._%-]+)\b`)
	plaintextKeyRE      = regexp.MustCompile(`(^|[&[:space:]])([[:alnum:]_%.-]+)[[:blank:]]*=`)
	sensitiveTrafficKey = map[string]bool{
		"access_token":  true,
		"accesstoken":   true,
		"refresh_token": true,
		"refreshtoken":  true,
		"id_token":      true,
		"idtoken":       true,
		"client_secret": true,
		"clientsecret":  true,
		"oauth_token":   true,
		"oauthtoken":    true,
		"api_key":       true,
		"apikey":        true,
		"key":           true,
		"token":         true,
		"secret":        true,
		"code":          true,
		"password":      true,
	}
)

func redactHeaders(hdr http.Header) map[string]string {
	if len(hdr) == 0 {
		return nil
	}
	out := make(map[string]string, len(hdr))
	for key, values := range hdr {
		out[key] = redactHeaderValue(key, strings.Join(values, ", "))
	}
	return out
}

func redactHeaderValue(key, value string) string {
	if sensitiveHeaderNames[strings.ToLower(key)] || sensitiveTrafficKey[strings.ToLower(key)] {
		return trafficRedacted
	}
	return redactTokenPatterns(value)
}

func redactTokenPatterns(text string) string {
	text = urlEncodedTokenRe.ReplaceAllString(text, trafficRedacted)
	return bearerTokenRe.ReplaceAllString(text, trafficRedacted)
}

func redactPath(rawURI string) string {
	// Fragments can contain OAuth results and are never needed to identify a request.
	rawURI, _, _ = strings.Cut(rawURI, "#")
	base, rawQuery, found := strings.Cut(rawURI, "?")
	if found {
		query, valid := redactEncodedFields(rawQuery)
		if !valid {
			return redactTokenPatterns(base)
		}
		rawURI = base + "?" + query
	}
	return redactTokenPatterns(rawURI)
}

func redactEncodedFields(raw string) (string, bool) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", false
	}
	changed := false
	for key := range values {
		if sensitiveTrafficKey[strings.ToLower(key)] {
			values.Set(key, trafficRedacted)
			changed = true
		}
	}
	if changed {
		return values.Encode(), true
	}
	return raw, true
}

func redactBodyText(raw []byte, contentEncoding, contentType string) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	plain, err := decodeCaptureEncoding(raw, contentEncoding)
	if err != nil {
		return "", false
	}
	if len(plain) > maxCaptureBodyBytes {
		// A partial body can end inside a credential or its escaped key.
		return "", true
	}
	if !utf8.Valid(plain) {
		return "", false
	}

	text := string(plain)
	trimmed := strings.TrimSpace(text)
	mediaType, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	mediaType = strings.TrimSpace(mediaType)
	switch {
	case mediaType == "text/event-stream" || strings.HasPrefix(trimmed, "data:"):
		text = redactEventStream(text)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") ||
		strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
		text = redactJSONBody(trimmed)
	case mediaType == "application/x-www-form-urlencoded" ||
		(mediaType == "" && strings.Contains(trimmed, "=") && !strings.ContainsAny(trimmed, " \t\n\r")):
		text, _ = redactEncodedFields(trimmed)
	case mediaType == "" || mediaType == "text/plain":
		text = redactPlaintextFields(text)
	default:
		// Other structured formats cannot be safely decoded by the traffic logger.
		return "", false
	}
	return redactTokenPatterns(text), false
}

func redactPlaintextFields(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		for _, match := range plaintextKeyRE.FindAllStringSubmatch(line, -1) {
			key, err := url.QueryUnescape(match[2])
			if err == nil && sensitiveTrafficKey[strings.ToLower(key)] {
				// Free-form values can contain spaces or delimiters. Drop the whole line's content.
				lines[i] = key + "=" + trafficRedacted
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

func redactJSONBody(text string) string {
	if !json.Valid([]byte(text)) {
		return ""
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return ""
	}
	redactJSONFields(value)
	redacted, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(redacted)
}

func redactJSONFields(value any) {
	switch fields := value.(type) {
	case map[string]any:
		for key, child := range fields {
			if sensitiveTrafficKey[strings.ToLower(key)] {
				fields[key] = trafficRedacted
			} else {
				redactJSONFields(child)
			}
		}
	case []any:
		for _, child := range fields {
			redactJSONFields(child)
		}
	}
}

func redactEventStream(text string) string {
	var out strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			out.WriteByte('\n')
		} else if data, ok := strings.CutPrefix(line, "data:"); ok {
			data = strings.TrimSpace(data)
			if data != "[DONE]" {
				data = redactJSONBody(data)
				if data == "" {
					return ""
				}
			}
			out.WriteString("data: " + data + "\n")
		}
	}
	return strings.TrimSpace(out.String())
}

func decodeCaptureEncoding(raw []byte, enc string) ([]byte, error) {
	var reader io.ReadCloser
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return raw, nil
	case "gzip", "x-gzip":
		var err error
		reader, err = gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
	case "deflate":
		var err error
		reader, err = zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			reader = flate.NewReader(bytes.NewReader(raw))
		}
	default:
		return nil, errors.New("unsupported traffic body encoding")
	}
	defer reader.Close()
	return io.ReadAll(io.LimitReader(reader, maxCaptureBodyBytes+1))
}

func redactTrafficError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		// url.Error includes the original URL, which can include userinfo and a query.
		return urlErr.Op + ": " + redactTokenPatterns(urlErr.Err.Error())
	}
	return redactTokenPatterns(err.Error())
}

// Redact entries from older daemons before giving them to API and CLI consumers.
func redactStoredTraffic(entry *TrafficEntry) {
	entry.Path = redactPath(entry.Path)
	for _, hdr := range []map[string]string{entry.ReqHeaders, entry.RespHeaders} {
		for key, value := range hdr {
			hdr[key] = redactHeaderValue(key, value)
		}
	}
	if entry.ReqTruncated {
		entry.ReqBody = ""
	} else {
		entry.ReqBody, entry.ReqTruncated = redactBodyText([]byte(entry.ReqBody), "", storedContentType(entry.ReqHeaders))
	}
	if entry.RespTruncated {
		entry.RespBody = ""
	} else {
		entry.RespBody, entry.RespTruncated = redactBodyText([]byte(entry.RespBody), "", storedContentType(entry.RespHeaders))
	}
}

func storedContentType(headers map[string]string) string {
	for name, value := range headers {
		if strings.EqualFold(name, "Content-Type") {
			return value
		}
	}
	return ""
}
