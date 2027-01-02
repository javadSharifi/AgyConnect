package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/javadSharifi/AgyConnect/v2/internal/accounts"
	"github.com/javadSharifi/AgyConnect/v2/internal/netutil"
	"github.com/javadSharifi/AgyConnect/v2/internal/vpn"
)

func (s *Server) handleAccountsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	active, list, err := s.accounts.ListAccounts()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	doc, _ := s.accounts.DoctorAccounts()
	access := s.accounts.CheckStoreAccess()
	writeJSON(w, http.StatusOK, map[string]any{
		"active":         active,
		"accounts":       list,
		"doctor":         doc,
		"access":         access,
		"pending_add":    s.accounts.HasPendingAdd(),
		"state_revision": active.StateRevision,
	})
}

func profileToSummary(p *accounts.Profile, active bool) accounts.AccountSummary {
	return accounts.AccountSummary{
		Name:           p.Name,
		Email:          p.Email,
		Fingerprint:    p.Fingerprint,
		SavedAt:        p.SavedAt,
		LastSwitchedAt: p.LastSwitchedAt,
		StateRevision:  p.StateRevision,
		Active:         active,
		Quota:          p.Quota,
	}
}

func (s *Server) handleAccountsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	var req struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)
	prof, err := s.accounts.SaveCurrentAccount(r.Context(), req.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, profileToSummary(prof, true))
}

func (s *Server) handleAccountsSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	var req struct {
		Name    string `json:"name"`
		Restart *bool  `json:"restart"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	restart := true
	if req.Restart != nil {
		restart = *req.Restart
	}
	res, err := s.accounts.SwitchAccount(r.Context(), req.Name, restart, true)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAccountsDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	var req struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.accounts.DeleteAccount(req.Name); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state_revision": s.accounts.ReadStateRevision()})
}

func (s *Server) handleAccountsAddBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	if err := s.accounts.BeginAddAccount(r.Context(), true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state_revision": s.accounts.ReadStateRevision()})
}

func (s *Server) handleAccountsAddFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	var req struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)
	prof, err := s.accounts.FinishAddAccount(r.Context(), req.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, profileToSummary(prof, true))
}

func (s *Server) handleAccountsAddCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindAccount)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()
	if err := s.accounts.CancelAddAccount(r.Context(), true, true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state_revision": s.accounts.ReadStateRevision()})
}

var defaultAPIDoH = netutil.NewDoHResolver()

func (s *Server) quotaClient() *accounts.QuotaClient {
	var httpClient *http.Client
	if raw := vpn.GetActiveProxyURL(s.opts.Paths); raw != "" {
		if proxyCfg, err := netutil.ParseProxyURL(raw); err == nil && proxyCfg != nil {
			httpClient = netutil.NewHTTPClient(proxyCfg, 15*time.Second, defaultAPIDoH)
		}
	}
	if httpClient == nil {
		httpClient = netutil.NewHTTPClient(nil, 15*time.Second, defaultAPIDoH)
	}
	return accounts.NewQuotaClient(httpClient)
}

func (s *Server) handleAccountsQuota(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	release, err := s.opCoord.BeginOp(opKindQuota)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	defer release()

	var req struct {
		Name    string `json:"name"`
		IfStale bool   `json:"if_stale"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = json.NewDecoder(r.Body).Decode(&req)

	client := s.quotaClient()
	if client.HTTP != nil {
		defer client.HTTP.CloseIdleConnections()
	}
	name := strings.TrimSpace(req.Name)
	if name != "" {
		snap, err := s.accounts.RefreshAccountQuota(r.Context(), client, name)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.invalidateAccountsCache()
		resp := map[string]any{
			"name":  name,
			"quota": snap,
		}
		if active, list, lErr := s.accounts.ListAccounts(); lErr == nil {
			resp["state_revision"] = active.StateRevision
			resp["active"] = active
			resp["accounts"] = list
		} else {
			resp["state_revision"] = s.accounts.ReadStateRevision()
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	var (
		active accounts.ActiveStatus
		list   []accounts.AccountSummary
	)
	if req.IfStale {
		active, list, err = s.accounts.RefreshStaleQuotas(r.Context(), client, 60*time.Second)
	} else {
		active, list, err = s.accounts.RefreshAllQuotas(r.Context(), client)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateAccountsCache()
	writeJSON(w, http.StatusOK, map[string]any{
		"active":         active,
		"accounts":       list,
		"state_revision": active.StateRevision,
	})
}
