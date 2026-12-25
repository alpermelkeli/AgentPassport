package kyaverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type vectorFile struct {
	Now         int64
	Issuer      string
	Audience    string
	JWKS        json.RawMessage
	Revocations string
	Cases       []vectorCase
}

type vectorCase struct {
	Name    string
	Request struct {
		Method, Authority, Path, Body string
		Query                         *string
		Headers                       map[string]string
	}
	Digest   string `json:"request_digest"`
	Action   string
	Amount   *string
	Currency string
	Expect   struct {
		Status int
		Code   string
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func loadVectors(t testing.TB) (vectorFile, Config) {
	data, err := os.ReadFile("../../../testvectors/verification.json")
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body := file.Revocations
		if strings.HasSuffix(r.URL.Path, "jwks.json") {
			body = string(file.JWKS)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	return file, Config{Issuer: file.Issuer, Audience: file.Audience, Client: client,
		now: func() time.Time { return time.Unix(file.Now, 0) }}
}

func (c vectorCase) toRequest() *request {
	return &request{c.Request.Method, c.Request.Authority, c.Request.Path, c.Request.Query, c.Request.Headers, []byte(c.Request.Body)}
}

func find(t testing.TB, file vectorFile, name string) vectorCase {
	for _, c := range file.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no vector named %q", name)
	return vectorCase{}
}

// The same file is run by the Java verifier, so the two implementations cannot drift apart.
func TestSharedVectors(t *testing.T) {
	file, config := loadVectors(t)
	if len(file.Cases) < 60 {
		t.Fatalf("only %d vectors", len(file.Cases))
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			r := c.toRequest()
			if r.digest() != c.Digest {
				t.Errorf("digest %s, want %s", r.digest(), c.Digest)
			}
			got := decide(v, r, c)
			if want := fmt.Sprintf("%d %s", c.Expect.Status, c.Expect.Code); got != want {
				t.Errorf("got %s, want %s", got, want)
			}
		})
	}
}

func decide(v *Verifier, r *request, c vectorCase) string {
	checked, err := v.verifier.verify(r)
	if err == nil {
		var amount *Money
		if c.Amount != nil {
			if amount, err = ParseMoney(*c.Amount, c.Currency); err != nil {
				return "403 amount-invalid"
			}
		}
		_, err = v.authorizer.authorize(checked, c.Action, amount, nil)
	}
	var rejection *Rejection
	if errors.As(err, &rejection) {
		return fmt.Sprintf("%d %s", rejection.Status, rejection.Code)
	}
	if err != nil {
		return err.Error()
	}
	return "200 allowed"
}

func TestRFC9421Example(t *testing.T) {
	query := "param=Value&Pet=dog"
	r := &request{method: "POST", authority: "example.com", path: "/foo", query: &query, headers: map[string]string{
		"date": "Tue, 20 Apr 2021 02:07:55 GMT", "content-type": "application/json", "content-length": "18"}}
	sig, err := findSignature(`sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`,
		"sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:", func(item) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	base, err := sig.base(r)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs")
	if !ed25519.Verify(key, []byte(base), sig.value) {
		t.Error("the RFC's own example does not verify")
	}
}

func TestMalformedFields(t *testing.T) {
	for _, text := range []string{"a=1,", "a=1, a=2", "A=1", `a=("x"`, `a=("x""y")`, `a="x`, "a=:!!:", "a=1.5", "a=", "a=1 b=2", "a=1;p=1;p=2", "a=?", `a="\`} {
		if _, err := parseDictionary(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func FuzzParseDictionary(f *testing.F) {
	f.Add(`sig1=("@method" "x";sf);created=1;keyid="a\"b";flag, b=:AA==:`)
	f.Fuzz(func(t *testing.T, text string) {
		members, err := parseDictionary(text)
		if err != nil {
			return
		}
		for _, m := range members {
			again, err := parseItem(serialize(m.item))
			if err != nil || serialize(again) != serialize(m.item) {
				t.Errorf("%q does not survive serialization", text)
			}
		}
	})
}

// newService runs the vectors' requests through the complete HTTP handler.
func newService(t testing.TB) (vectorFile, *Verifier) {
	file, config := loadVectors(t)
	v, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	amount := func(r *http.Request, body []byte) (string, error) {
		var order struct{ Amount json.Number }
		err := json.Unmarshal(body, &order)
		return order.Amount.String(), err
	}
	v.HandleAction("GET /api/products", Action{Name: "catalog.read"}, func(w http.ResponseWriter, r *http.Request) {
		agent, _ := FromContext(r.Context())
		fmt.Fprint(w, agent.Principal)
	})
	v.HandleAction("POST /api/orders", Action{Name: "order.create", Amount: amount, Currency: "TRY"}, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fail") == "panic" {
			panic(http.ErrAbortHandler)
		}
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		w.Write(body)
	})
	return file, v
}

func httpRequest(c vectorCase) *http.Request {
	target := c.Request.Path
	if c.Request.Query != nil {
		target += "?" + *c.Request.Query
	}
	r := httptest.NewRequest(c.Request.Method, target, strings.NewReader(c.Request.Body))
	r.Host = c.Request.Authority
	for name, value := range c.Request.Headers {
		r.Header.Set(name, value)
	}
	return r
}

func TestHandler(t *testing.T) {
	file, v := newService(t)
	send := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		return w
	}
	read, order := find(t, file, "read products"), find(t, file, "order within limits")

	if w := send(httpRequest(read)); w.Code != 200 || w.Body.String() != "alper@cs.example.edu" {
		t.Errorf("read: %d %s", w.Code, w.Body)
	}
	if w := send(httpRequest(order)); w.Code != 201 || w.Body.String() != order.Request.Body {
		t.Errorf("order: %d %s", w.Code, w.Body)
	}
	if w := send(httpRequest(order)); w.Code != 401 || !strings.Contains(w.Body.String(), "problems/replayed") {
		t.Errorf("replay: %d %s", w.Code, w.Body)
	}
	if w := send(httptest.NewRequest("GET", "/api/products", nil)); w.Code != 200 || w.Body.String() != "" {
		t.Errorf("a client without a passport: %d %s", w.Code, w.Body)
	}
	v.config.Required = true
	if w := send(httptest.NewRequest("GET", "/api/products", nil)); w.Code != 401 {
		t.Errorf("required mode: %d", w.Code)
	}
}

func TestUnmappedRouteIsClosedToAgents(t *testing.T) {
	file, config := loadVectors(t)
	v, _ := New(config)
	defer v.Close()
	v.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) { t.Error("the handler ran") })
	w := httptest.NewRecorder()
	v.ServeHTTP(w, httpRequest(find(t, file, "read products")))
	if w.Code != 403 || !strings.Contains(w.Body.String(), "action-not-mapped") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}

func TestPanicGivesTheMoneyBack(t *testing.T) {
	file, v := newService(t)
	r := httpRequest(find(t, file, "order within limits"))
	r.Header.Set("X-Fail", "panic")
	func() {
		defer func() { recover() }()
		v.ServeHTTP(httptest.NewRecorder(), r)
	}()
	for key, s := range v.authorizer.spending {
		if s.total.Sign() != 0 {
			t.Errorf("%s still has %s reserved", key, s.total)
		}
	}
}

func TestParallelRequestsCannotOverspend(t *testing.T) {
	file, v := newService(t)
	checked, err := v.verifier.verify(find(t, file, "order within limits").toRequest())
	if err != nil {
		t.Fatal(err)
	}
	amount, _ := ParseMoney("180", "TRY")
	results := make([]bool, 50)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			_, err := v.authorizer.authorize(checked, "order.create", amount, nil)
			results[i] = err == nil
		})
	}
	wg.Wait()
	if n := len(slices.DeleteFunc(results, func(ok bool) bool { return !ok })); n != 5 {
		t.Errorf("%d orders of 180 TRY fit into 1000 TRY", n)
	}
}

func TestServiceLimit(t *testing.T) {
	file, v := newService(t)
	checked, _ := v.verifier.verify(find(t, file, "order within limits").toRequest())
	amount, _ := ParseMoney("180", "TRY")
	limit, _ := ParseMoney("100", "TRY")
	if _, err := v.authorizer.authorize(checked, "order.create", amount, limit); err == nil || !strings.Contains(err.Error(), "approval-required") {
		t.Errorf("got %v", err)
	}
}

func BenchmarkVerify(b *testing.B) {
	file, v := newService(b)
	r := find(b, file, "order within limits").toRequest()
	for b.Loop() {
		clear(v.verifier.nonces)
		if _, err := v.verifier.verify(r); err != nil {
			b.Fatal(err)
		}
	}
}
