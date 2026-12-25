// Command payments is the mock payment API of the demo. It moves no real money.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"

	"kya.dev/kyaverify"
)

type paymentRequest struct {
	IBAN     string      `json:"iban"`
	Amount   json.Number `json:"amount"`
	Currency string      `json:"currency"`
	Note     string      `json:"note"`
}

type payment struct {
	ID int `json:"id"`
	paymentRequest
	PaidByAgent string `json:"paidByAgent"`
	OnBehalfOf  string `json:"onBehalfOf"`
}

type payments struct {
	mu   sync.Mutex
	list []payment
}

var iban = regexp.MustCompile(`^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$`)

// parse is used for the visa check and by the handler, so both see the same amount.
func parse(body []byte) (paymentRequest, error) {
	var p paymentRequest
	err := json.Unmarshal(body, &p)
	if err == nil && p.Currency != "TRY" {
		err = errors.New("only TRY is supported")
	}
	return p, err
}

func amount(_ *http.Request, body []byte) (string, error) {
	p, err := parse(body)
	return p.Amount.String(), err
}

func (s *payments) create(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&raw); err != nil {
		http.Error(w, "malformed JSON", http.StatusBadRequest)
		return
	}
	p, err := parse(raw)
	value, amountErr := p.Amount.Float64()
	if err != nil || amountErr != nil || value <= 0 || !iban.MatchString(p.IBAN) {
		http.Error(w, "a payment needs an iban, a positive amount and currency TRY", http.StatusUnprocessableEntity)
		return
	}
	agent, _ := kyaverify.FromContext(r.Context())
	s.mu.Lock()
	defer s.mu.Unlock()
	done := payment{len(s.list) + 1, p, agent.ID, agent.Principal}
	s.list = append(s.list, done)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(done)
}

// history shows a principal's own payments only.
func (s *payments) history(w http.ResponseWriter, r *http.Request) {
	agent, _ := kyaverify.FromContext(r.Context())
	s.mu.Lock()
	defer s.mu.Unlock()
	own := []payment{}
	for _, p := range s.list {
		if p.OnBehalfOf == agent.Principal {
			own = append(own, p)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(own)
}

func newHandler(c kyaverify.Config) (*kyaverify.Verifier, error) {
	c.Required = true // Nobody pays anonymously.
	kya, err := kyaverify.New(c)
	if err != nil {
		return nil, err
	}
	s := &payments{}
	kya.HandleAction("POST /v1/payments", kyaverify.Action{Name: "payments.pay", Amount: amount, Currency: "TRY"}, s.create)
	kya.HandleAction("GET /v1/payments", kyaverify.Action{Name: "payments.read"}, s.history)
	return kya, nil
}

// newControl is the same API protected by nothing but a shared API key. The attack suite uses it for comparison.
func newControl(key string) http.Handler {
	s := &payments{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/payments", s.create)
	mux.HandleFunc("GET /v1/payments", s.history)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Api-Key")), []byte(key)) != 1 {
			http.Error(w, "API key required", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	refresh, err := time.ParseDuration(env("KYA_REVOCATION_REFRESH", "30s"))
	if err != nil {
		log.Fatal(err)
	}
	var handler http.Handler
	if key := os.Getenv("CONTROL_API_KEY"); key != "" {
		log.Print("WARNING: agent verification is off, this is the control service of the attack suite")
		handler = newControl(key)
	} else if handler, err = newHandler(kyaverify.Config{Issuer: env("KYA_ISSUER", "http://127.0.0.1:9100"), Audience: env("KYA_AUDIENCE", "pay.example.com"),
		RevocationRefresh: refresh, EventsURL: os.Getenv("KYA_EVENTS_URL"), EventsToken: os.Getenv("KYA_EVENTS_TOKEN")}); err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: env("ADDR", "127.0.0.1:8081"), Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("payments API on http://%s", server.Addr)
	log.Fatal(server.ListenAndServe())
}
