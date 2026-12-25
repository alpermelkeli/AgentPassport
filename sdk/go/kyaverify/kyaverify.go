// Package kyaverify lets a Go service decide, for each request from an AI agent, whether to serve it.
//
//	kya, err := kyaverify.New(kyaverify.Config{Issuer: "https://pa.kya.dev", Audience: "pay.example.com"})
//	kya.HandleAction("POST /v1/payments", kyaverify.Action{Name: "payments.pay", Currency: "TRY", Amount: amount}, pay)
//	http.ListenAndServe(":8081", kya)
package kyaverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Config describes the service. Issuer and Audience are required.
type Config struct {
	// Issuer is the origin of the passport authority.
	Issuer string
	// Audience is this service's public host, with the port if it is not the default one.
	Audience string
	// Required refuses requests without a passport instead of passing them through.
	Required bool
	// RequireSignedQuery also refuses requests whose query string is not covered by the signature.
	RequireSignedQuery bool
	// RevocationRefresh defaults to 30 s; RevocationMaxAge, after which requests are refused, to 60 s.
	RevocationRefresh, RevocationMaxAge time.Duration
	// MaxBody is the largest signed body accepted; it defaults to 1 MiB.
	MaxBody int64
	// EventsURL and EventsToken say where to report decisions; empty keeps them in the log only.
	EventsURL, EventsToken string
	// Client calls the authority; the default has a 3 s timeout.
	Client *http.Client

	now func() time.Time
}

// Action names the visa action a route performs.
type Action struct {
	Name string
	// Amount reads what the request costs, as a decimal number. Leave it nil for actions without an amount.
	Amount   func(r *http.Request, body []byte) (string, error)
	Currency string
	// ApprovalAbove is this service's own rule: ask the principal above this amount.
	ApprovalAbove string

	serviceLimit *Money
}

// Agent is the verified sender of a request.
type Agent struct{ ID, Principal, PassportID string }

type agentKey struct{}

// FromContext returns the verified agent, or false for a normal client.
func FromContext(ctx context.Context) (Agent, bool) {
	a, ok := ctx.Value(agentKey{}).(Agent)
	return a, ok
}

// Verifier is an http.Handler that checks agents before calling the routes registered on it.
type Verifier struct {
	config     Config
	verifier   *verifier
	authorizer *authorizer
	mux        *http.ServeMux
	actions    map[string]Action
	events     chan event
	stop       chan struct{}
}

// New starts fetching the revocation list in the background; Close stops it.
func New(c Config) (*Verifier, error) {
	if c.Issuer == "" || c.Audience == "" {
		return nil, errors.New("kyaverify: Issuer and Audience are required")
	}
	if c.RevocationRefresh == 0 {
		c.RevocationRefresh = 30 * time.Second
	}
	if c.RevocationMaxAge == 0 {
		c.RevocationMaxAge = 60 * time.Second
	}
	if c.MaxBody == 0 {
		c.MaxBody = 1 << 20
	}
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 3 * time.Second}
	}
	if c.now == nil {
		c.now = time.Now
	}
	a := &authority{issuer: c.Issuer, maxAge: c.RevocationMaxAge, client: c.Client, now: c.now}
	v := &Verifier{
		config:     c,
		verifier:   &verifier{authority: a, audience: c.Audience, requireSignedQuery: c.RequireSignedQuery, now: c.now, nonces: map[string]int64{}},
		authorizer: &authorizer{authority: a, audience: c.Audience, now: c.now, spending: map[string]spent{}, usedApprovals: map[string]int64{}},
		mux:        http.NewServeMux(),
		actions:    map[string]Action{},
		events:     make(chan event, 1000),
		stop:       make(chan struct{}),
	}
	go a.poll(c.RevocationRefresh, v.stop)
	if c.EventsURL != "" {
		go v.sendEvents()
	}
	return v, nil
}

// Close stops the background work.
func (v *Verifier) Close() { close(v.stop) }

// HandleAction registers a route agents may use if their visa contains the action. Like
// http.ServeMux.Handle, it panics if the registration itself is wrong.
func (v *Verifier) HandleAction(pattern string, action Action, handler http.HandlerFunc) {
	if action.Name == "" {
		panic("kyaverify: an action needs a name")
	}
	if action.ApprovalAbove != "" {
		limit, err := ParseMoney(action.ApprovalAbove, action.Currency)
		if err != nil {
			panic("kyaverify: " + err.Error())
		}
		action.serviceLimit = limit
	}
	v.actions[pattern] = action
	v.mux.HandleFunc(pattern, handler)
}

// HandleFunc registers a route that is closed to agents.
func (v *Verifier) HandleFunc(pattern string, handler http.HandlerFunc) {
	v.mux.HandleFunc(pattern, handler)
}

func (v *Verifier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("KYA-Passport") == "" && r.Header.Get("KYA-Approval") == "" {
		if v.config.Required {
			writeProblem(w, unauthenticated("passport-required", "this service only accepts verified agents"))
			return
		}
		v.mux.ServeHTTP(w, r)
		return
	}

	e := event{Type: "request.allowed", Code: "allowed", Method: r.Method, Host: v.config.Audience, Path: r.URL.EscapedPath()}
	recorder := &statusRecorder{ResponseWriter: w}
	if err := v.serve(recorder, r, &e); err != nil {
		var rejection *Rejection
		if !errors.As(err, &rejection) {
			rejection = unavailable("internal-error", "the request could not be checked")
			slog.Error("verification failed", "error", err)
		}
		e.Type, e.Code, e.Settled = "request.denied", rejection.Code, false
		writeProblem(recorder, rejection)
	}
	e.Status = recorder.status
	v.report(e)
}

func (v *Verifier) serve(w *statusRecorder, r *http.Request, e *event) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, v.config.MaxBody+1))
	if err != nil {
		return unauthenticated("body-mismatch", "the body could not be read")
	}
	if int64(len(body)) > v.config.MaxBody {
		return &Rejection{Status: 413, Code: "body-too-large", Reason: "the signed body is too large"}
	}
	checked, err := v.verifier.verify(toRequest(r, body))
	if err != nil {
		return err
	}
	e.Passport, e.Agent = checked.passport.id, checked.passport.agentID

	// An agent may only reach routes that say which visa action they are.
	_, pattern := v.mux.Handler(r)
	action, ok := v.actions[pattern]
	if !ok {
		return forbidden("action-not-mapped", "this endpoint is not available to agents")
	}
	e.Action = action.Name
	var amount *Money
	if action.Amount != nil {
		text, err := action.Amount(r, body)
		if err != nil || text == "" {
			return forbidden("amount-unknown", "the amount could not be read from the request")
		}
		if amount, err = ParseMoney(text, action.Currency); err != nil {
			return forbidden("amount-invalid", err.Error())
		}
		e.Amount, e.Currency = amount.Decimal(), amount.Currency
	}
	release, err := v.authorizer.authorize(checked, action.Name, amount, action.serviceLimit)
	if err != nil {
		return err
	}
	defer func() {
		// Also runs if the handler panics, in which case nothing was settled.
		if !e.Settled {
			release()
		}
	}()
	agent := Agent{checked.passport.agentID, checked.passport.principal, checked.passport.id}
	r = r.WithContext(context.WithValue(r.Context(), agentKey{}, agent))
	r.Body = io.NopCloser(bytes.NewReader(body))
	v.mux.ServeHTTP(w, r)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	e.Settled = w.status < 400
	return nil
}

func toRequest(r *http.Request, body []byte) *request {
	headers := map[string]string{}
	for name, values := range r.Header {
		trimmed := make([]string, len(values))
		for i, value := range values {
			trimmed[i] = strings.TrimSpace(value)
		}
		headers[strings.ToLower(name)] = strings.Join(trimmed, ", ")
	}
	defaultPort := ":80"
	if r.TLS != nil {
		defaultPort = ":443"
	}
	// The raw target, because decoding and encoding it again might not give the text that was signed.
	path, query, hasQuery := strings.Cut(r.RequestURI, "?")
	result := &request{method: r.Method, authority: strings.TrimSuffix(strings.ToLower(r.Host), defaultPort),
		path: path, headers: headers, body: body}
	if hasQuery {
		result.query = &query
	}
	return result
}

func writeProblem(w http.ResponseWriter, r *Rejection) {
	problem := map[string]any{"type": "https://kya.dev/problems/" + r.Code, "title": "Agent request rejected",
		"status": r.Status, "reason": r.Reason}
	if r.RequestDigest != "" {
		problem["title"] = "Principal approval required"
		problem["request_digest"] = r.RequestDigest
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(r.Status)
	json.NewEncoder(w).Encode(problem)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// event has the same fields as the Java verifier's report.
type event struct {
	Type     string `json:"type"`
	Code     string `json:"code"`
	Passport string `json:"passport,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	Action   string `json:"action,omitempty"`
	Amount   string `json:"amount,omitempty"`
	Currency string `json:"currency,omitempty"`
	Status   int    `json:"status"`
	Settled  bool   `json:"settled"`
}

// report never makes a request wait; events are dropped if the platform is down.
func (v *Verifier) report(e event) {
	slog.Info("kya decision", "code", e.Code, "passport", e.Passport, "action", e.Action, "status", e.Status)
	if v.config.EventsURL == "" {
		return
	}
	select {
	case v.events <- e:
	default:
		slog.Warn("event queue is full, dropping an event")
	}
}

func (v *Verifier) sendEvents() {
	client := &http.Client{Timeout: 3 * time.Second}
	for {
		select {
		case <-v.stop:
			return
		case e := <-v.events:
			body, _ := json.Marshal(e)
			r, err := http.NewRequest("POST", v.config.EventsURL, bytes.NewReader(body))
			if err != nil {
				slog.Warn("could not report an event", "error", err)
				continue
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+v.config.EventsToken)
			response, err := client.Do(r)
			if err != nil {
				slog.Warn("could not report an event", "error", err)
				continue
			}
			response.Body.Close()
			if response.StatusCode >= 300 {
				slog.Warn("the event endpoint refused an event", "status", response.StatusCode)
			}
		}
	}
}
