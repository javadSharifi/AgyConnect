package accounts

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Structured error categories and codes for Google API & network diagnostics.
const (
	ErrCategoryNetwork     = "network"
	ErrCategoryTLS         = "tls"
	ErrCategoryAuth        = "auth"
	ErrCategoryEligibility = "eligibility"
	ErrCategoryRateLimit   = "rate_limit"
	ErrCategoryUpstream    = "upstream"
	ErrCategorySchema      = "schema"

	ErrCodeDNSFailure          = "DNS_FAILURE"
	ErrCodeProxyFailure        = "PROXY_CONNECTION_FAILED"
	ErrCodeSocketAccessDenied  = "SOCKET_ACCESS_DENIED"
	ErrCodeTimeout             = "CONNECTION_TIMEOUT"
	ErrCodeNetworkInterrupted  = "NETWORK_INTERRUPTED"
	ErrCodeTLSHandshake        = "TLS_HANDSHAKE_FAILED"
	ErrCodeCertValidation      = "CERTIFICATE_VALIDATION_FAILED"
	ErrCodeCaptivePortal       = "CAPTIVE_PORTAL_OR_HTML_RESPONSE"
	ErrCodeAuthInvalid         = "AUTH_INVALID_OR_EXPIRED"
	ErrCodeUnsupportedLocation = "UNSUPPORTED_LOCATION"
	ErrCodeRegionRestricted    = "REGION_RESTRICTED"
	ErrCodeAccountUnavailable  = "ACCOUNT_SUSPENDED_OR_UNAVAILABLE"
	ErrCodeBadRequest          = "BAD_REQUEST"
	ErrCodeEndpointNotFound    = "ENDPOINT_NOT_FOUND"
	ErrCodeRateLimited         = "RATE_LIMITED"
	ErrCodeUpstreamUnavailable = "UPSTREAM_SERVICE_UNAVAILABLE"
	ErrCodeMalformedResponse   = "MALFORMED_API_RESPONSE"
)

// GoogleAPIError is a structured, diagnostic representation of a Google API or transport failure.
type GoogleAPIError struct {
	Code           string            `json:"code"`
	Category       string            `json:"category"`
	HTTPStatus     int               `json:"http_status,omitempty"`
	RPCStatus      string            `json:"rpc_status,omitempty"`
	RPCReason      string            `json:"rpc_reason,omitempty"`
	Method         string            `json:"method,omitempty"`
	Message        string            `json:"message"`
	Explanation    string            `json:"explanation"`
	Suggestion     string            `json:"suggestion"`
	Retryable      bool              `json:"retryable"`
	ReauthRequired bool              `json:"reauth_required"`
	RetryAfter     time.Duration     `json:"retry_after,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

func (e *GoogleAPIError) Error() string {
	if e.Method != "" && e.HTTPStatus > 0 {
		return fmt.Sprintf("%s [%s HTTP %d]: %s", e.Method, e.Code, e.HTTPStatus, e.Message)
	}
	if e.HTTPStatus > 0 {
		return fmt.Sprintf("[%s HTTP %d]: %s", e.Code, e.HTTPStatus, e.Message)
	}
	return fmt.Sprintf("[%s]: %s", e.Code, e.Message)
}

type googleRPCEnvelope struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
		Details []struct {
			Type     string            `json:"@type"`
			Reason   string            `json:"reason"`
			Domain   string            `json:"domain"`
			Metadata map[string]string `json:"metadata"`
		} `json:"details"`
	} `json:"error"`
}

// ClassifyGoogleHTTPResponse parses Google's google.rpc.Status / ErrorInfo JSON or fallback HTTP status.
func ClassifyGoogleHTTPResponse(method string, status int, header http.Header, body []byte) *GoogleAPIError {
	ge := &GoogleAPIError{
		HTTPStatus: status,
		Method:     method,
	}
	if header != nil {
		if ra := parseRetryAfter(header.Get("Retry-After")); ra > 0 {
			ge.RetryAfter = ra
		}
	}

	var env googleRPCEnvelope
	if json.Unmarshal(body, &env) == nil && (env.Error.Message != "" || env.Error.Status != "") {
		ge.RPCStatus = strings.TrimSpace(env.Error.Status)
		ge.Message = truncateUTF8(strings.TrimSpace(env.Error.Message), 300)
		for _, d := range env.Error.Details {
			isErrorInfo := strings.Contains(strings.ToLower(d.Type), "errorinfo")
			if ge.RPCReason == "" && d.Reason != "" {
				ge.RPCReason = strings.TrimSpace(d.Reason)
			}
			if ge.Metadata == nil && len(d.Metadata) > 0 {
				ge.Metadata = d.Metadata
			}
			if isErrorInfo && d.Reason != "" {
				ge.RPCReason = strings.TrimSpace(d.Reason)
				if len(d.Metadata) > 0 {
					ge.Metadata = d.Metadata
				}
				break
			}
		}
	} else {
		raw := strings.TrimSpace(string(body))
		if looksLikeHTML(header, raw) {
			ge.Code = ErrCodeCaptivePortal
			ge.Category = ErrCategoryNetwork
			ge.Message = "Received HTML instead of JSON from upstream endpoint"
			ge.Explanation = "A transparent proxy, firewall block page, or captive portal intercepted the Google API request."
			ge.Suggestion = "Verify proxy/VPN connectivity and check that no captive portal or TLS-intercepting middlebox is blocking googleapis.com."
			return ge
		}
		if raw != "" {
			ge.Message = truncateUTF8(raw, 240)
		} else {
			ge.Message = http.StatusText(status)
		}
	}

	lowerMsg := strings.ToLower(ge.Message)
	upperReason := strings.ToUpper(ge.RPCReason)
	upperStatus := strings.ToUpper(ge.RPCStatus)

	switch {
	case upperReason == "UNSUPPORTED_LOCATION" ||
		strings.Contains(lowerMsg, "location is not supported") ||
		strings.Contains(lowerMsg, "region is not supported") ||
		strings.Contains(lowerMsg, "country is not supported"):
		ge.Code = ErrCodeUnsupportedLocation
		ge.Category = ErrCategoryEligibility
		ge.Explanation = "Google reported that the current network egress location or account region is not supported for this service."
		ge.Suggestion = "Check your active network route/egress location and verify regional availability for your Google account."
		return ge

	case strings.Contains(lowerMsg, "suspended") || strings.Contains(lowerMsg, "disabled") || upperReason == "ACCOUNT_SUSPENDED":
		ge.Code = ErrCodeAccountUnavailable
		ge.Category = ErrCategoryEligibility
		ge.Explanation = "Google indicates the account or Cloud Code Assist service is suspended or disabled."
		ge.Suggestion = "Check your Google account status and Google Cloud Console service enablement, or switch to another active account."
		return ge
	}

	switch status {
	case http.StatusUnauthorized:
		ge.Code = ErrCodeAuthInvalid
		ge.Category = ErrCategoryAuth
		ge.ReauthRequired = true
		ge.Explanation = "The OAuth access token was rejected or has expired."
		ge.Suggestion = "Refresh the account credentials or sign in again."
	case http.StatusBadRequest:
		if upperStatus == "FAILED_PRECONDITION" {
			ge.Code = ErrCodeRegionRestricted
			ge.Category = ErrCategoryEligibility
			ge.Explanation = "Google rejected the request due to an account, project, or regional precondition."
			ge.Suggestion = "Verify that the Google account is eligible and has completed Code Assist onboarding."
		} else {
			ge.Code = ErrCodeBadRequest
			ge.Category = ErrCategorySchema
			ge.Explanation = "Google rejected the request payload as invalid."
			ge.Suggestion = "Check client compatibility and request parameters."
		}
	case http.StatusForbidden:
		ge.Code = ErrCodeRegionRestricted
		ge.Category = ErrCategoryEligibility
		ge.Explanation = "Access to the Google endpoint was denied (HTTP 403)."
		ge.Suggestion = "Verify account eligibility, Cloud project permissions, and network egress region."
	case http.StatusNotFound:
		ge.Code = ErrCodeEndpointNotFound
		ge.Category = ErrCategorySchema
		ge.Explanation = "The requested Google API endpoint or resource was not found (HTTP 404)."
		ge.Suggestion = "Check if Google updated the upstream API path or if the account lacks an assigned project."
	case http.StatusTooManyRequests:
		ge.Code = ErrCodeRateLimited
		ge.Category = ErrCategoryRateLimit
		ge.Retryable = true
		ge.Explanation = "Google rate-limited the request (HTTP 429)."
		ge.Suggestion = "Wait briefly before retrying or switch to another account if quota is exhausted."
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		ge.Code = ErrCodeUpstreamUnavailable
		ge.Category = ErrCategoryUpstream
		ge.Retryable = true
		ge.Explanation = fmt.Sprintf("Google returned a transient server error (HTTP %d).", status)
		ge.Suggestion = "Retry after a short delay; Google's upstream service may be temporarily degraded."
	default:
		ge.Code = fmt.Sprintf("HTTP_%d", status)
		ge.Category = ErrCategoryUpstream
		ge.Explanation = fmt.Sprintf("Unexpected HTTP %d response from Google.", status)
		ge.Suggestion = "Inspect network diagnostics and upstream response details."
	}
	return ge
}

// ClassifyTransportError converts low-level network, DNS, TLS, and timeout errors into a GoogleAPIError.
func ClassifyTransportError(method string, err error) *GoogleAPIError {
	if err == nil {
		return nil
	}
	var existing *GoogleAPIError
	if errors.As(err, &existing) {
		return existing
	}

	ge := &GoogleAPIError{
		Method:  method,
		Message: err.Error(),
	}

	var dnsErr *net.DNSError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var netErr net.Error

	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		ge.Code = ErrCodeTimeout
		ge.Category = ErrCategoryNetwork
		ge.Retryable = true
		ge.Explanation = "The connection or request to Google timed out."
		ge.Suggestion = "Check network latency, active VPN node health, or firewall packet drops."

	case errors.As(err, &dnsErr):
		ge.Code = ErrCodeDNSFailure
		ge.Category = ErrCategoryNetwork
		ge.Retryable = true
		ge.Explanation = fmt.Sprintf("DNS resolution failed for %q.", dnsErr.Name)
		ge.Suggestion = "Check DNS settings or enable DNS-over-HTTPS / VPN routing to avoid DNS poisoning."

	case errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid):
		ge.Code = ErrCodeCertValidation
		ge.Category = ErrCategoryTLS
		ge.Explanation = "TLS certificate validation failed."
		ge.Suggestion = "Verify that AgyConnect's ca-bundle.pem is present and no untrusted middlebox is intercepting TLS."

	case strings.Contains(strings.ToLower(err.Error()), "tls:") || strings.Contains(strings.ToLower(err.Error()), "handshake"):
		ge.Code = ErrCodeTLSHandshake
		ge.Category = ErrCategoryTLS
		ge.Retryable = true
		ge.Explanation = "TLS handshake with Google or the upstream proxy failed."
		ge.Suggestion = "Check TLS/ALPN compatibility or enable Anti-DPI fragmentation if DPI is resetting ClientHello."

	case strings.Contains(strings.ToLower(err.Error()), "socks") || strings.Contains(strings.ToLower(err.Error()), "proxyconnect"):
		ge.Code = ErrCodeProxyFailure
		ge.Category = ErrCategoryNetwork
		ge.Retryable = true
		ge.Explanation = "Failed to establish a tunnel through the configured local or upstream proxy."
		ge.Suggestion = "Verify that the local MITM proxy or Xray VPN node is running and reachable."

	case isWindowsWFP10013(err.Error()):
		ge.Code = ErrCodeSocketAccessDenied
		ge.Category = ErrCategoryNetwork
		ge.Retryable = false
		ge.Explanation = "Windows blocked the direct outbound socket (WSAEACCES / error 10013), typically due to Windows Filtering Platform (WFP), firewall, or a conflicting VPN."
		ge.Suggestion = "Check Windows Firewall, third-party security/VPN software, or route traffic through the local proxy/VPN tunnel."

	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(strings.ToLower(err.Error()), "connection reset"):
		ge.Code = ErrCodeNetworkInterrupted
		ge.Category = ErrCategoryNetwork
		ge.Retryable = true
		ge.Explanation = "The network stream was interrupted before the full response arrived."
		ge.Suggestion = "Retry the request or switch to a more stable VPN node."

	default:
		ge.Code = ErrCodeNetworkInterrupted
		ge.Category = ErrCategoryNetwork
		ge.Retryable = true
		ge.Explanation = "A network transport error occurred while contacting Google."
		ge.Suggestion = "Run Google Diagnostics to test DNS, proxy, and endpoint connectivity."
	}
	return ge
}

// ReadHTTPBodySafe reads and decompresses (gzip/deflate) an HTTP response body up to maxBytes,
// returning any stream read error instead of silently swallowing truncated responses.
func ReadHTTPBodySafe(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, fmt.Errorf("empty HTTP response")
	}
	var reader io.Reader = resp.Body
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch enc {
	case "gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip reader: %w", err)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	case "deflate":
		fl := flate.NewReader(resp.Body)
		defer func() { _ = fl.Close() }()
		reader = fl
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes))
	if err != nil {
		return data, fmt.Errorf("read response body: %w", err)
	}
	return data, nil
}

func looksLikeHTML(header http.Header, body string) bool {
	if header != nil && strings.Contains(strings.ToLower(header.Get("Content-Type")), "text/html") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

func parseRetryAfter(val string) time.Duration {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
		if secs > 60 {
			secs = 60
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(s); err == nil {
		d := time.Until(t)
		if d > 0 {
			if d > 60*time.Second {
				return 60 * time.Second
			}
			return d
		}
	}
	return 0
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes] + "..."
}

func jitteredBackoff(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	base := 250 * time.Millisecond * time.Duration(1<<attempt)
	if base > 4*time.Second {
		base = 4 * time.Second
	}
	jitter := time.Duration(rand.Int64N(int64(base/2 + 1)))
	return base/2 + jitter
}

func isCaptiveHTMLBody(b []byte) bool {
	return looksLikeHTML(nil, string(bytes.TrimSpace(b)))
}

// isWindowsWFP10013 detects direct outbound socket permission blocks (WSAEACCES / 10013)
// from Windows Filtering Platform or local firewalls, excluding proxyconnect errors.
func isWindowsWFP10013(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "proxyconnect") {
		return false
	}
	return strings.Contains(lower, "forbidden by its access permissions") ||
		strings.Contains(lower, "wsaeacces") ||
		(strings.Contains(lower, "connectex:") && strings.Contains(lower, "10013"))
}
