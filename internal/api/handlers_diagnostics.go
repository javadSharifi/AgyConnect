package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/checker"
	"github.com/javadSharifi/AgyConnect/v2/internal/config"
	"github.com/javadSharifi/AgyConnect/v2/internal/launcher"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

type diagnosticStepResult struct {
	Layer       string                   `json:"layer"`
	Target      string                   `json:"target"`
	OK          bool                     `json:"ok"`
	LatencyMs   int64                    `json:"latency_ms"`
	Summary     string                   `json:"summary"`
	ErrorDetail *accounts.GoogleAPIError `json:"error_detail,omitempty"`
}

func (s *Server) handleGoogleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	var steps []diagnosticStepResult

	// 1. Local CA & Bundle Integrity
	caStart := time.Now()
	caBundleOK := false
	caSummary := "ca-bundle.pem missing"
	if s.opts.Paths != nil {
		if info, err := os.Stat(s.opts.Paths.CABundle()); err == nil && info.Size() > 0 {
			caBundleOK = true
			caSummary = "ca-bundle.pem present and non-empty"
		}
	}
	steps = append(steps, diagnosticStepResult{
		Layer:     "tls_ca_bundle",
		Target:    "ca-bundle.pem",
		OK:        caBundleOK,
		LatencyMs: time.Since(caStart).Milliseconds(),
		Summary:   caSummary,
	})

	// 2. Local MITM Proxy Health
	proxyStart := time.Now()
	port := launcher.FindHealthyPort(s.opts.PreferredPort, s.opts.Paths, true)
	proxySummary := "not running"
	if port > 0 {
		proxySummary = "healthy"
	}
	steps = append(steps, diagnosticStepResult{
		Layer:     "local_mitm_proxy",
		Target:    "127.0.0.1",
		OK:        port > 0,
		LatencyMs: time.Since(proxyStart).Milliseconds(),
		Summary:   proxySummary,
	})

	// 3. DNS Resolution Check for Google Endpoints
	for _, host := range []string{
		"oauth2.googleapis.com",
		"accounts.google.com",
		"daily-cloudcode-pa.googleapis.com",
		"generativelanguage.googleapis.com",
		"aisandbox-pa.googleapis.com",
		"gemini.google.com",
	} {
		dnsStart := time.Now()
		dCtx, dCancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := net.DefaultResolver.LookupHost(dCtx, host)
		dCancel()
		if err != nil {
			steps = append(steps, diagnosticStepResult{
				Layer:       "dns",
				Target:      host,
				OK:          false,
				LatencyMs:   time.Since(dnsStart).Milliseconds(),
				Summary:     "DNS lookup failed",
				ErrorDetail: accounts.ClassifyTransportError("LookupHost", err),
			})
		} else {
			resolved := ""
			var parsedIPs []net.IP
			for _, ipStr := range ips {
				if resolved == "" {
					resolved = ipStr
				}
				if ip := net.ParseIP(ipStr); ip != nil {
					parsedIPs = append(parsedIPs, ip)
				}
			}
			poisoned := netutil.IsPoisonedOrPrivateDNS(parsedIPs)
			summary := "Resolved " + resolved
			var detail *accounts.GoogleAPIError
			if poisoned {
				summary = "Resolved " + resolved + " (poisoned/non-public DNS; DoH fallback active)"
				detail = &accounts.GoogleAPIError{
					Code:        accounts.ErrCodeDNSFailure,
					Category:    accounts.ErrCategoryNetwork,
					Message:     summary,
					Explanation: "System DNS returned a non-public or sinkhole IP instead of a valid Google address.",
					Suggestion:  "AgyConnect's proxy automatically falls back to DoH (1.1.1.1 / 8.8.8.8); disable NordVPN Threat Protection or use AgyConnect's built-in VPN for clean system DNS.",
				}
			}
			steps = append(steps, diagnosticStepResult{
				Layer:       "dns",
				Target:      host,
				OK:          !poisoned,
				LatencyMs:   time.Since(dnsStart).Milliseconds(),
				Summary:     summary,
				ErrorDetail: detail,
			})
		}
	}

	// 4. Upstream Proxy / VPN & Gemini API Edge Probe
	var proxyCfg *netutil.ProxyConfig
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		proxyCfg, _ = netutil.ParseProxyURL(raw)
	}
	status, reachMs, reachErr := checker.ProbeReach(ctx, proxyCfg, 8*time.Second)
	var reachDetail *accounts.GoogleAPIError
	if reachErr != "" {
		if status > 0 {
			reachDetail = accounts.ClassifyGoogleHTTPResponse("ProbeReach", status, nil, []byte(reachErr))
		} else {
			reachDetail = accounts.ClassifyTransportError("ProbeReach", context.DeadlineExceeded)
			reachDetail.Message = reachErr
		}
	}
	reachSummary := "Reachable (HTTP 400 expected)"
	if reachErr != "" {
		reachSummary = reachErr
	}
	steps = append(steps, diagnosticStepResult{
		Layer:       "google_api_edge",
		Target:      "generativelanguage.googleapis.com",
		OK:          reachErr == "",
		LatencyMs:   reachMs,
		Summary:     reachSummary,
		ErrorDetail: reachDetail,
	})

	// 5. Active Account Store Consistency & OAuth / CloudCode Check
	var doc *accounts.DoctorReport
	var active accounts.ActiveStatus
	acctStep := diagnosticStepResult{
		Layer:   "account_session",
		Target:  "",
		OK:      false,
		Summary: "No active session",
	}
	if s.accounts != nil {
		doc, _ = s.accounts.DoctorAccounts()
		active, _ = s.accounts.GetActiveStatus()
		acctStep.Target = active.Email
		acctStep.OK = active.SignedIn && (doc == nil || doc.Healthy)
		if active.SignedIn {
			qc := s.quotaClient()
			if qc.HTTP != nil {
				defer qc.HTTP.CloseIdleConnections()
			}
			qStart := time.Now()
			snap, err := s.accounts.RefreshAccountQuota(ctx, qc, active.ProfileName)
			acctStep.LatencyMs = time.Since(qStart).Milliseconds()
			if err != nil {
				acctStep.OK = false
				acctStep.Summary = err.Error()
				var ge *accounts.GoogleAPIError
				if errors.As(err, &ge) {
					acctStep.ErrorDetail = ge
				}
			} else if snap != nil && snap.Error != "" {
				acctStep.OK = false
				acctStep.Summary = snap.Error
			} else {
				acctStep.OK = true
				acctStep.Summary = "OAuth & CloudCode quota verified"
			}
		}
	}
	steps = append(steps, acctStep)

	// 6. Antigravity Language Server Log Inspection
	lsStart := time.Now()
	lsPath := launcher.FindAntigravityLSLogPath()
	lsStep := diagnosticStepResult{
		Layer:     "antigravity_ls_log",
		Target:    lsPath,
		OK:        true,
		LatencyMs: time.Since(lsStart).Milliseconds(),
		Summary:   "language_server.log not found (IDE not launched yet)",
	}
	if lsPath != "" {
		if lsLines, err := launcher.TailAntigravityLSLog(lsPath, 200); err == nil {
			sum := launcher.AnalyzeAntigravityLSLog(lsLines)
			lsStep.LatencyMs = time.Since(lsStart).Milliseconds()
			lsStep.Summary = sum.Summary
			if sum.IssueCode != "" {
				lsStep.OK = false
				cat := accounts.ErrCategoryAuth
				switch sum.IssueCode {
				case "UNSUPPORTED_LOCATION":
					cat = accounts.ErrCategoryEligibility
				case "SOCKET_ACCESS_DENIED", "WEBCHANNEL_DISCONNECT":
					cat = accounts.ErrCategoryNetwork
				}
				msg := sum.LastErrorLine
				if redacted := redactLogLines([]string{msg}); len(redacted) > 0 {
					msg = redacted[0]
				}
				lsStep.ErrorDetail = &accounts.GoogleAPIError{
					Code:        sum.IssueCode,
					Category:    cat,
					Message:     msg,
					Explanation: sum.Summary,
					Suggestion:  sum.Suggestion,
				}
			}
		}
	}
	steps = append(steps, lsStep)

	for _, st := range steps {
		if !st.OK {
			comp := "antigravity"
			if st.Layer == "dns" || st.Layer == "local_mitm_proxy" {
				comp = "route"
			}
			config.DefaultLogger().Log("WARN", comp, "google diagnostic failed layer=%s target=%s summary=%q", st.Layer, st.Target, st.Summary)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at":     time.Now().UTC().Format(time.RFC3339),
		"active_account": active,
		"store_doctor":   doc,
		"steps":          steps,
	})
}
