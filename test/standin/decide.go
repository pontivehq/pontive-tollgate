package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// The decision route, AuthZEN's evaluation and billing's record-only
// consume, as Pontive answers them (pontive-spec 56 §5, 58 §12), for the
// gateway tests. What a call is answered depends on its resource's id:
//
//	…denied…      refused by authorization, not_permitted by the subject
//	…approval…    approval_required, until POST /test/approve approves the
//	              request; then allowed once
//	…actorlimit…  refused by entitlement: the agent's actor limit
//	…payerlimit…  refused by entitlement: the payer's allowance used up
//	…busylong…    429 consume_busy, Retry-After 30, every time
//	…busy…        429 consume_busy, Retry-After 0, the first time for its
//	              transaction id; then as any other
//
// A transaction id that is not 1 to 128 printable ASCII characters is
// refused 400 invalid_request, as the decision route refuses it, so a
// session's id hashed into one is seen to fit (56 §6.2). Any other call is
// allowed, under billing's replay rules (58 §12 finding 1): a transaction id first decided for another call_digest is
// idempotency_key_reused, and one replayed past its third replay is
// idempotency_key_exhausted. While POST /test/decisions has set billing
// down, a decision allowed by authorization is answered 503
// entitlement_unavailable, and a record-only consume 503 too.

// asked is one request the stand-in answered, as GET /test/decisions lists
// it.
type asked struct {
	Route         string          `json:"route"`
	Status        int             `json:"status"`
	Audience      string          `json:"audience,omitempty"`
	CallDigest    string          `json:"call_digest,omitempty"`
	TransactionID string          `json:"transaction_id,omitempty"`
	Permission    string          `json:"permission,omitempty"`
	Resource      *resource       `json:"resource,omitempty"`
	Feature       string          `json:"feature,omitempty"`
	Quantity      string          `json:"quantity,omitempty"`
	Approval      json.RawMessage `json:"approval,omitempty"`
	RecordOnly    bool            `json:"record_only,omitempty"`
}

type resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// txn is a transaction id billing decided: the call it was first decided
// for, and how many times it was replayed.
type txn struct {
	digest  string
	replays int
	busy    bool
}

// approvalRequest is an approval request the stand-in made.
type approvalRequest struct {
	id     string
	status string
}

// maxReplays is how many replays billing answers per transaction id.
const maxReplays = 3

// maxTransactionID is the longest transaction id the decision route takes.
const maxTransactionID = 128

// printable is whether s is 1 to n printable ASCII characters.
func printable(s string, n int) bool {
	if s == "" || len(s) > n {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// keyed answers a Pontive route for the stand-in's secret key only,
// counting each call as name.
func (s *standin) keyed(name string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.count(name)
		if r.Header.Get("Authorization") != "Bearer "+s.secretKey {
			writeJSON(w, http.StatusUnauthorized, apiError("authentication_error", "unauthenticated", "the key is not the stand-in's"))
			return
		}
		h(w, r)
	}
}

func apiError(typ, code, message string) map[string]any {
	return map[string]any{"error": map[string]any{"type": typ, "code": code, "message": message}}
}

// record adds a to the log and writes the answer.
func (s *standin) record(w http.ResponseWriter, a asked, status int, body any, header map[string]string) {
	a.Status = status
	s.dmu.Lock()
	s.asked = append(s.asked, a)
	s.dmu.Unlock()
	for k, v := range header {
		w.Header().Set(k, v)
	}
	writeJSON(w, status, body)
}

// claimsOf verifies a token the stand-in signed, for audience when one is
// named: a token whose aud lacks it is refused (58 §12 finding 2).
func (s *standin) claimsOf(token, audience string) (map[string]any, error) {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, err
	}
	payload, err := obj.Verify(&s.key.PublicKey)
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	if exp, _ := claims["exp"].(float64); int64(exp) < time.Now().Unix() {
		return nil, errors.New("the token has expired")
	}
	if audience != "" && !slices.Contains(audiences(claims["aud"]), audience) {
		return nil, fmt.Errorf("the token is not for %s", audience)
	}
	return claims, nil
}

func audiences(aud any) []string {
	switch a := aud.(type) {
	case string:
		return []string{a}
	case []any:
		var out []string
		for _, v := range a {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// approval is the approval request for key: made pending on its first
// call, and answered approved, once, after POST /test/approve.
func (s *standin) approval(key string) (req *approvalRequest, approved bool) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	req = s.approvals[key]
	if req == nil {
		req = &approvalRequest{id: fmt.Sprintf("apr_%04d", len(s.approvals)+1), status: "pending"}
		s.approvals[key] = req
	}
	if req.status == "approved" {
		req.status = "used"
		delete(s.approvals, key)
		return req, true
	}
	return req, false
}

func (s *standin) approvalRequired(req *approvalRequest) map[string]any {
	return map[string]any{
		"allowed": false, "reason": "approval_required", "refused_side": nil, "retry_after": 30,
		"approval_request": map[string]any{
			"id": req.id, "status": "pending", "retry_after": 30,
			"url": s.issuer + "/approve?approval_request=" + req.id,
		},
	}
}

func (s *standin) approve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.dmu.Lock()
	defer s.dmu.Unlock()
	for _, req := range s.approvals {
		if req.id == body.ID && req.status == "pending" {
			req.status = "approved"
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	http.Error(w, "no pending approval request "+body.ID, http.StatusNotFound)
}

func (s *standin) decide(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token         string          `json:"token"`
		Audience      string          `json:"audience"`
		Permission    string          `json:"permission"`
		Resource      *resource       `json:"resource"`
		Mode          string          `json:"mode"`
		Feature       string          `json:"feature"`
		Quantity      string          `json:"quantity"`
		TransactionID string          `json:"transaction_id"`
		CallDigest    string          `json:"call_digest"`
		Approval      json.RawMessage `json:"approval"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("validation_error", "invalid_request", err.Error()))
		return
	}
	a := asked{
		Route: "decision", Audience: body.Audience, CallDigest: body.CallDigest, TransactionID: body.TransactionID,
		Permission: body.Permission, Resource: body.Resource, Feature: body.Feature, Quantity: body.Quantity, Approval: body.Approval,
	}
	claims, err := s.claimsOf(body.Token, body.Audience)
	if err != nil {
		s.record(w, a, http.StatusBadRequest, apiError("validation_error", "invalid_token", err.Error()), nil)
		return
	}
	if body.Mode != "consume" || body.Feature == "" || body.TransactionID == "" || !strings.HasPrefix(body.CallDigest, "sha256:") {
		s.record(w, a, http.StatusBadRequest, apiError("validation_error", "invalid_request",
			"a consume decision names its feature, its transaction_id and its call_digest"), nil)
		return
	}
	if !printable(body.TransactionID, maxTransactionID) {
		s.record(w, a, http.StatusBadRequest, apiError("validation_error", "invalid_request",
			"transaction_id is 1 to 128 printable ASCII characters"), nil)
		return
	}
	id := ""
	if body.Resource != nil {
		id = body.Resource.ID
	}
	decision := func(allowed bool, refusedBy, reason string, authorization, entitlement map[string]any) map[string]any {
		d := map[string]any{
			"object": "decision", "allowed": allowed, "transaction_id": body.TransactionID, "customer_id": nil,
			"refused_by": nil, "reason": nil, "authorization": authorization, "entitlement": entitlement,
			"principal": map[string]any{"sub": claims["sub"], "act": claims["act"], "org_id": claims["org_id"], "client_id": claims["client_id"]},
		}
		if !allowed {
			d["refused_by"], d["reason"] = refusedBy, reason
		}
		return d
	}
	entitlementRefused := func(reason string, limit map[string]any) {
		s.record(w, a, http.StatusOK, decision(false, "entitlement", reason, map[string]any{"allowed": true},
			map[string]any{"object": "entitlement_consumption", "allowed": false, "reason": reason, "limit": limit,
				"replayed": false, "warnings": []any{}, "on_unavailable": "allow"}), nil)
	}
	busy := func(retryAfter string) {
		s.record(w, a, http.StatusTooManyRequests, apiError("rate_limit_error", "consume_busy",
			"consume_busy: retry with the same transaction_id"), map[string]string{"Retry-After": retryAfter})
	}

	switch {
	case strings.Contains(id, "denied"):
		s.record(w, a, http.StatusOK, decision(false, "authorization", "not_permitted",
			map[string]any{"allowed": false, "reason": "not_permitted", "refused_side": "subject"}, nil), nil)
		return
	case strings.Contains(id, "approval"):
		req, approved := s.approval("decision:" + body.TransactionID + ":" + body.CallDigest)
		if !approved {
			s.record(w, a, http.StatusOK, decision(false, "approval", "approval_required", s.approvalRequired(req),
				map[string]any{"object": "entitlement_check", "allowed": true, "on_unavailable": "allow"}), nil)
			return
		}
	case strings.Contains(id, "actorlimit"):
		entitlementRefused("actor_limit_reached", map[string]any{
			"target":  map[string]any{"type": "actor", "actor_type": "agent", "actor_id": "agt_e2e", "per": nil},
			"measure": map[string]any{"feature": body.Feature, "pricing_unit": nil}, "allowance": "500", "used": "496",
		})
		return
	case strings.Contains(id, "payerlimit"):
		entitlementRefused("allowance_exhausted", map[string]any{"allowance": "500", "used": "500", "remaining": "0", "limit": "hard"})
		return
	case strings.Contains(id, "busylong"):
		busy("30")
		return
	}
	if s.billingDown.Load() {
		e := apiError("internal_error", "entitlement_unavailable", "billing did not answer after authorization answered")
		e["error"].(map[string]any)["details"] = []any{map[string]any{"field": "authorization.allowed", "message": "true"}}
		s.record(w, a, http.StatusServiceUnavailable, e, nil)
		return
	}

	s.dmu.Lock()
	t := s.txns[body.TransactionID]
	if t == nil {
		t = &txn{}
		s.txns[body.TransactionID] = t
	}
	if strings.Contains(id, "busy") && !t.busy {
		t.busy = true
		s.dmu.Unlock()
		busy("0")
		return
	}
	replayed := false
	status, refusal := http.StatusOK, map[string]any(nil)
	switch {
	case t.digest == "":
		t.digest = body.CallDigest
	case t.digest != body.CallDigest:
		status, refusal = http.StatusUnprocessableEntity, apiError("validation_error", "idempotency_key_reused",
			"the transaction_id was recorded for another call: its call_digest differs")
	case t.replays >= maxReplays:
		status, refusal = http.StatusUnprocessableEntity, apiError("validation_error", "idempotency_key_exhausted",
			"the transaction_id was replayed 3 times")
	default:
		t.replays++
		replayed = true
	}
	s.dmu.Unlock()
	if refusal != nil {
		s.record(w, a, status, refusal, nil)
		return
	}
	s.record(w, a, http.StatusOK, decision(true, "", "", map[string]any{"allowed": true, "reason": nil, "refused_side": nil},
		map[string]any{"object": "entitlement_consumption", "allowed": true, "reason": nil, "limit": nil,
			"replayed": replayed, "warnings": []any{}, "on_unavailable": "allow"}), nil)
}

// evaluate is AuthZEN's evaluation: a check by token, for its audience.
func (s *standin) evaluate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Subject struct {
			Type       string `json:"type"`
			ID         string `json:"id"`
			Properties struct {
				Audience string `json:"audience"`
			} `json:"properties"`
		} `json:"subject"`
		Action struct {
			Name string `json:"name"`
		} `json:"action"`
		Resource resource `json:"resource"`
		Context  struct {
			Approval json.RawMessage `json:"approval"`
		} `json:"context"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("validation_error", "invalid_request", err.Error()))
		return
	}
	a := asked{Route: "check", Audience: body.Subject.Properties.Audience, Permission: body.Action.Name, Resource: &body.Resource, Approval: body.Context.Approval}
	if body.Subject.Type != "token" {
		s.record(w, a, http.StatusBadRequest, apiError("validation_error", "invalid_request", "the stand-in checks by token only"), nil)
		return
	}
	if _, err := s.claimsOf(body.Subject.ID, a.Audience); err != nil {
		s.record(w, a, http.StatusBadRequest, apiError("validation_error", "invalid_token", err.Error()), nil)
		return
	}
	switch id := body.Resource.ID; {
	case strings.Contains(id, "denied"):
		s.record(w, a, http.StatusOK, map[string]any{"decision": false, "context": map[string]any{"reason": "not_permitted", "refused_side": "subject"}}, nil)
	case strings.Contains(id, "approval"):
		req, approved := s.approval("check:" + body.Action.Name + ":" + body.Resource.Type + ":" + id + ":" + string(body.Context.Approval))
		if approved {
			s.record(w, a, http.StatusOK, map[string]any{"decision": true}, nil)
			return
		}
		ctx := s.approvalRequired(req)
		delete(ctx, "allowed")
		s.record(w, a, http.StatusOK, map[string]any{"decision": false, "context": ctx}, nil)
	default:
		s.record(w, a, http.StatusOK, map[string]any{"decision": true}, nil)
	}
}

// consume is billing's record-only consume, the late write of a call let
// through while billing did not answer.
func (s *standin) consume(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Feature       string `json:"feature"`
		Quantity      string `json:"quantity"`
		TransactionID string `json:"transaction_id"`
		RecordOnly    bool   `json:"record_only"`
		CallDigest    string `json:"call_digest"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("validation_error", "invalid_request", err.Error()))
		return
	}
	a := asked{Route: "consume", Feature: body.Feature, Quantity: body.Quantity, TransactionID: body.TransactionID, RecordOnly: body.RecordOnly, CallDigest: body.CallDigest}
	if s.billingDown.Load() {
		s.record(w, a, http.StatusServiceUnavailable, apiError("internal_error", "unavailable", "billing is down"), nil)
		return
	}
	s.record(w, a, http.StatusOK, map[string]any{"object": "entitlement_consumption", "allowed": true, "replayed": false, "on_unavailable": "allow"}, nil)
}
