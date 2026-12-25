// Command kya-check tells you whether your passport authority and signing proxy speak the formats the AgentPassport
// verifiers expect. It prints no tokens, keys or names, so you can share what it prints.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"kya.dev/kyaverify"
)

const usage = `Usage:
  kya-check authority -url URL [-issuer ISS] [-passport FILE] [-grant FILE] [-revoked JTI]
      Checks the passport authority's keys and revocation list, and optionally tokens it issued.
  kya-check proxy -url URL [-issuer ISS] [-audience HOST] [-listen ADDR] [-tls-cert FILE -tls-key FILE] [-requests N]
      Plays the demo shop. Point your signing proxy at it and see what is wrong with each request.
  kya-check digest METHOD HOST PATH [BODY-FILE]
      Prints the request digest and the text it is calculated from.

-url is where the passport authority can be reached now; -issuer is its name in the tokens, if that is different.
`

func main() {
	slog.SetDefault(slog.New(slog.DiscardHandler)) // The verifier's own log would repeat what we print.
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	fixes := 0
	switch os.Args[1] {
	case "authority":
		fixes, err = checkAuthority(os.Args[2:])
	case "proxy":
		fixes, err = checkProxy(os.Args[2:])
	case "digest":
		err = printDigest(os.Args[2:])
	default:
		err = errors.New("unknown command\n\n" + usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kya-check:", err)
		os.Exit(2)
	}
	if fixes > 0 {
		os.Exit(1)
	}
}

// authority is what we know about the passport authority under test.
type authority struct {
	keys    map[string]ed25519.PublicKey
	revoked map[string]bool
}

type options struct {
	*flag.FlagSet
	url, issuer string
}

func newOptions(name string) *options {
	o := &options{FlagSet: flag.NewFlagSet(name, flag.ExitOnError)}
	o.StringVar(&o.url, "url", "", "where the passport authority can be reached")
	o.StringVar(&o.issuer, "issuer", "", "its name in the tokens (default: the same as -url)")
	return o
}

func (o *options) parse(args []string) error {
	o.Parse(args)
	o.url = strings.TrimSuffix(o.url, "/")
	if o.issuer == "" {
		o.issuer = o.url
	}
	if u, err := url.Parse(o.url); err != nil || u.Host == "" {
		return errors.New("-url must be the passport authority's address, for example http://127.0.0.1:9100")
	}
	return nil
}

func fetch(address string) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(address)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("it answered %s", response.Status)
	}
	return io.ReadAll(io.LimitReader(response.Body, 10<<20))
}

func (r *report) authority(url, issuer string, now time.Time) *authority {
	a := &authority{}
	body, err := fetch(url + "/.well-known/jwks.json")
	if r.check(err == nil, "GET /.well-known/jwks.json works", "GET %s/.well-known/jwks.json must work without a login: %v", url, err) {
		a.keys = r.jwks(body)
	}
	body, err = fetch(url + "/v1/revocations")
	if r.check(err == nil, "GET /v1/revocations works", "GET %s/v1/revocations must work without a login: %v", url, err) {
		a.revoked = r.revocations(string(body), issuer, a.keys, now)
	}
	return a
}

func checkAuthority(args []string) (int, error) {
	o := newOptions("authority")
	passport := o.String("passport", "", "file with a passport this authority issued")
	grant := o.String("grant", "", "file with an approval grant it issued")
	revoked := o.String("revoked", "", "jti of a passport you just revoked")
	if err := o.parse(args); err != nil {
		return 0, err
	}
	r := &report{}
	a := r.authority(o.url, o.issuer, time.Now())
	if *revoked != "" {
		r.check(a.revoked[*revoked], "the revoked passport is on the list", "the passport given with -revoked is not on the list")
	}
	for _, file := range []struct {
		name  string
		check func(token string)
	}{
		{*passport, func(token string) { r.passport(token, o.issuer, "", a.keys, time.Now()) }},
		{*grant, func(token string) { r.grant(token, o.issuer, "", "", "", a.keys, time.Now()) }},
	} {
		if file.name == "" {
			continue
		}
		data, err := os.ReadFile(file.name)
		if err != nil {
			return 0, err
		}
		file.check(strings.TrimSpace(string(data)))
	}
	r.print(os.Stdout)
	fmt.Println(verdict(r.fixes()))
	return r.fixes(), nil
}

func verdict(fixes int) string {
	if fixes == 0 {
		return "\nEverything checked here fits the verifiers."
	}
	return fmt.Sprintf("\n%d to fix.", fixes)
}

// redirect lets the verifier find an authority whose name in the tokens is not where it runs now.
type redirect struct{ from, to string }

func (d redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	target, err := url.Parse(d.to + strings.TrimPrefix(r.URL.String(), d.from))
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.URL, r.Host = target, target.Host
	return http.DefaultTransport.RoundTrip(r)
}

// shop answers like the demo shop, using the real verifier, and explains every request on out.
type shop struct {
	url, issuer, audience string
	verifier              *kyaverify.Verifier
	out                   io.Writer

	mu           sync.Mutex
	count, fixes int
	done         func(count int)
}

func newShop(url, issuer, audience string, out io.Writer) (*shop, error) {
	v, err := kyaverify.New(kyaverify.Config{Issuer: issuer, Audience: audience, Required: true, RevocationRefresh: 5 * time.Second,
		Client: &http.Client{Timeout: 3 * time.Second, Transport: redirect{issuer, url}}})
	if err != nil {
		return nil, err
	}
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
	}
	amount := func(_ *http.Request, body []byte) (string, error) {
		var order struct{ Amount json.Number }
		err := json.Unmarshal(body, &order)
		return order.Amount.String(), err
	}
	v.HandleAction("GET /api/products", kyaverify.Action{Name: "catalog.read"}, reply(200, `[{"id":"usb-c-hub-7","price":450}]`))
	v.HandleAction("POST /api/orders", kyaverify.Action{Name: "order.create", Amount: amount, Currency: "TRY"}, reply(201, `{"id":5521}`))
	return &shop{url: url, issuer: issuer, audience: audience, verifier: v, out: out}, nil
}

func (s *shop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil {
		http.Error(w, "the body could not be read", http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	q := received{method: r.Method, host: strings.ToLower(r.Host), target: r.RequestURI, headers: map[string]string{}, body: body}
	defaultPort := ":80"
	if r.TLS != nil {
		defaultPort = ":443"
	}
	q.host = strings.TrimSuffix(q.host, defaultPort)
	for name, values := range r.Header {
		q.headers[strings.ToLower(name)] = strings.Join(values, ", ")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Read again for every request, so that a repaired authority is noticed. Its own problems are listed at the start.
	a := (&report{}).authority(s.url, s.issuer, time.Now())
	report := &report{}
	report.request(q, s.issuer, s.audience, a, time.Now())
	answer := httptest.NewRecorder()
	s.verifier.ServeHTTP(answer, r)

	s.count++
	s.fixes += s.explain(report, q, answer)
	for name, values := range answer.Header() {
		w.Header()[name] = values
	}
	w.WriteHeader(answer.Code)
	w.Write(answer.Body.Bytes())
	if s.done != nil {
		s.done(s.count)
	}
}

// explain prints one request and returns how many things are wrong with it.
func (s *shop) explain(r *report, q received, answer *httptest.ResponseRecorder) int {
	fmt.Fprintf(s.out, "\n#%d  %s %s\n", s.count, q.method, q.path())
	var problem struct {
		Type, Reason string
		Digest       string `json:"request_digest"`
	}
	json.Unmarshal(answer.Body.Bytes(), &problem)
	code := problem.Type[strings.LastIndexByte(problem.Type, '/')+1:]
	switch {
	case answer.Code < 300:
		r.add(ok, "the verifier accepted it (%d)", answer.Code)
	case code == "approval-required":
		r.add(ok, "the verifier asks for approval, as it should: %s\nrequest digest: %s\nAfter the approval, send the same request again with the grant in KYA-Approval.", problem.Reason, problem.Digest)
	case code == "action-not-allowed" || code == "action-not-mapped":
		r.add(note, "the sender is verified, but the visa or this shop does not offer the action: %s", problem.Reason)
	case r.fixes() == 0:
		// The explanation above does not cover this, so show the verifier's own reason.
		r.add(fix, "the verifier refused it (%d %s): %s", answer.Code, code, problem.Reason)
	default:
		r.add(note, "the verifier refused it (%d %s)", answer.Code, code)
	}
	r.print(s.out)
	return r.fixes()
}

func checkProxy(args []string) (int, error) {
	o := newOptions("proxy")
	audience := o.String("audience", "shop.example.com", "the host the agent calls")
	listen := o.String("listen", "127.0.0.1:8099", "address to listen on")
	cert := o.String("tls-cert", "", "certificate file, to serve HTTPS")
	key := o.String("tls-key", "", "private key file for the certificate")
	requests := o.Int("requests", 0, "stop after this many requests (default: run until Ctrl-C)")
	if err := o.parse(args); err != nil {
		return 0, err
	}
	first := &report{}
	fmt.Println("Passport authority:")
	first.authority(o.url, o.issuer, time.Now())
	first.print(os.Stdout)

	s, err := newShop(o.url, o.issuer, *audience, os.Stdout)
	if err != nil {
		return 0, err
	}
	defer s.verifier.Close()
	finished := make(chan struct{})
	s.done = func(count int) {
		if count == *requests {
			close(finished)
		}
	}
	server := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 5 * time.Second}
	failed := make(chan error, 1)
	go func() {
		if *cert != "" {
			failed <- server.ListenAndServeTLS(*cert, *key)
		} else {
			failed <- server.ListenAndServe()
		}
	}()
	fmt.Printf("\nPlaying %s on %s. Send GET /api/products or POST /api/orders through your signing proxy.\n", *audience, *listen)
	select {
	case err := <-failed:
		return 0, err
	case <-finished:
	}
	time.Sleep(100 * time.Millisecond) // lets the last answer reach the proxy
	total := first.fixes() + s.fixes
	fmt.Println(verdict(total))
	return total, nil
}

func printDigest(args []string) error {
	if len(args) < 3 {
		return errors.New("usage: kya-check digest METHOD HOST PATH [BODY-FILE]")
	}
	q := received{method: args[0], host: strings.ToLower(args[1]), target: args[2]}
	if len(args) > 3 {
		var err error
		if q.body, err = os.ReadFile(args[3]); err != nil {
			return err
		}
	}
	fmt.Printf("%s\n\n%s\n", q.digest(), q.digestText())
	return nil
}
