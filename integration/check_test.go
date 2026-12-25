package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	issuer = "https://pa.kya.dev"
	host   = "shop.example.com"
	hub    = `{"item":"usb-c-hub-7","qty":1,"amount":450}`
	cable  = `{"item":"usb-c-cable","qty":2,"amount":180}`
)

var b64 = base64.RawURLEncoding

// team plays a passport authority and a signing proxy. Every field can be made wrong.
type team struct {
	issuerKey, taskKey ed25519.PrivateKey
	jwk                object
	header             object // of the passport
	claims             object
	listHeader, list   object
	rawList            func(string) string

	components []string
	params     func(created int64, keyid string) string
	agent      string
	sign       func(base string) []byte
	headers    func(map[string]string)
	digest     func(body string) string
}

func x(key ed25519.PrivateKey) string { return b64.EncodeToString(key.Public().(ed25519.PublicKey)) }

func newTeam() *team {
	_, issuerKey, _ := ed25519.GenerateKey(nil)
	_, taskKey, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	kid := thumbprint(x(issuerKey))
	money := func(v int) object { return object{"value": v, "currency": "TRY"} }
	return &team{
		issuerKey: issuerKey, taskKey: taskKey,
		jwk:    object{"kty": "OKP", "crv": "Ed25519", "x": x(issuerKey), "kid": kid},
		header: object{"alg": "EdDSA", "typ": "JWT", "kid": kid},
		claims: object{"iss": issuer, "sub": "spiffe://kya.dev/ns/default/task/shop-7f3a", "aud": "kya:relying-parties", "jti": "pp_1",
			"iat": now, "nbf": now, "exp": now + 7200,
			"cnf": object{"jwk": object{"kty": "OKP", "crv": "Ed25519", "x": x(taskKey), "kid": thumbprint(x(taskKey))}},
			"kya": object{"task": object{"name": "shop-7f3a"}, "principal": object{"sub": "secret-person@cs.example.edu", "idp": "https://sso.example.edu"}, "parent": nil,
				"visa": object{"hosts": []any{host}, "actions": []any{object{"name": "catalog.read"},
					object{"name": "order.create", "per_request": money(500), "total": money(1000), "approval_above": money(300)}}}}},
		listHeader: object{"alg": "EdDSA", "typ": "kya-revocations+jwt", "kid": kid},
		list:       object{"iss": issuer, "iat": now, "revoked": []any{}, "step_up": []any{}},
		rawList:    func(s string) string { return s },
		components: []string{"@method", "@authority", "@path", "signature-agent", "kya-passport", "content-digest"},
		params: func(created int64, keyid string) string {
			return fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";nonce="%d";tag="web-bot-auth"`, created, created+60, keyid, time.Now().UnixNano())
		},
		agent:   `"` + issuer + `"`,
		sign:    func(base string) []byte { return ed25519.Sign(taskKey, []byte(base)) },
		headers: func(map[string]string) {},
		digest:  func(body string) string { return "sha-256=:" + sha([]byte(body)) + ":" },
	}
}

func (m *team) jws(header, claims object) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	return input + "." + b64.EncodeToString(ed25519.Sign(m.issuerKey, []byte(input)))
}

func (m *team) grant(digest string) string {
	return m.jws(object{"alg": "EdDSA", "typ": "kya-approval+jwt", "kid": m.header["kid"]}, object{"iss": issuer, "aud": "kya:relying-parties",
		"jti": "ag_1", "passport": "pp_1", "request_digest": digest, "exp": time.Now().Unix() + 300})
}

func (m *team) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/jwks.json":
		json.NewEncoder(w).Encode(object{"keys": []any{m.jwk}})
	case "/v1/revocations":
		io.WriteString(w, m.rawList(m.jws(m.listHeader, m.list)))
	default:
		http.NotFound(w, r)
	}
}

func (m *team) request(address, method, target, body string) *http.Request {
	r, _ := http.NewRequest(method, address+target, strings.NewReader(body))
	r.Host = host
	path, _, _ := strings.Cut(target, "?")
	values := map[string]string{"@method": method, "@authority": host, "@path": path, "signature-agent": m.agent, "kya-passport": m.jws(m.header, m.claims)}
	if body != "" {
		values["content-digest"] = m.digest(body)
	}
	var names []string
	base := ""
	for _, c := range m.components {
		if v, exists := values[c]; exists {
			names = append(names, `"`+c+`"`)
			base += `"` + c + `": ` + v + "\n"
		}
	}
	params := "(" + strings.Join(names, " ") + ")" + m.params(time.Now().Unix(), thumbprint(x(m.taskKey)))
	headers := map[string]string{"Signature-Agent": m.agent, "KYA-Passport": values["kya-passport"], "Signature-Input": "sig1=" + params,
		"Signature": "sig1=:" + base64.StdEncoding.EncodeToString(m.sign(base+`"@signature-params": `+params)) + ":"}
	if body != "" {
		headers["Content-Digest"] = values["content-digest"]
	}
	m.headers(headers)
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	return r
}

// run sends requests to the checker's shop and returns the answers and everything it printed.
func (m *team) run(t *testing.T, send func(address string, do func(*http.Request) (int, string))) (string, int) {
	t.Helper()
	pa := httptest.NewServer(m)
	defer pa.Close()
	var out bytes.Buffer
	first := &report{}
	first.authority(pa.URL, issuer, time.Now())
	first.print(&out)
	s, err := newShop(pa.URL, issuer, host, &out)
	if err != nil {
		t.Fatal(err)
	}
	defer s.verifier.Close()
	server := httptest.NewServer(s)
	defer server.Close()
	send(server.URL, func(r *http.Request) (int, string) {
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	})
	return out.String(), first.fixes() + s.fixes
}

func TestCorrectTeamPassesIncludingApproval(t *testing.T) {
	m := newTeam()
	out, fixes := m.run(t, func(address string, do func(*http.Request) (int, string)) {
		expect := func(want int, r *http.Request) string {
			status, body := do(r)
			if status != want {
				t.Errorf("status %d, want %d: %s", status, want, body)
			}
			return body
		}
		expect(200, m.request(address, "GET", "/api/products?q=hub", ""))
		expect(201, m.request(address, "POST", "/api/orders", cable))
		var problem struct {
			Digest string `json:"request_digest"`
		}
		json.Unmarshal([]byte(expect(403, m.request(address, "POST", "/api/orders", hub))), &problem)
		approved := m.request(address, "POST", "/api/orders", hub)
		approved.Header.Set("KYA-Approval", m.grant(problem.Digest))
		expect(201, approved)
	})
	if fixes != 0 {
		t.Errorf("%d fixes for a correct team:\n%s", fixes, out)
	}
	for _, secret := range []string{"secret-person", m.jws(m.header, m.claims), x(m.issuerKey)} {
		if strings.Contains(out, secret) {
			t.Error("the output contains something private")
		}
	}
}

// One mistake at a time. The checker must name it, and the real verifier must really refuse it.
func TestMistakesAreNamed(t *testing.T) {
	kya := func(m *team) object { return m.claims["kya"].(object) }
	visa := func(m *team) object { return kya(m)["visa"].(object) }
	order := func(m *team) object { return visa(m)["actions"].([]any)[1].(object) }
	signing := func(change func(string) string) func(*team) {
		return func(m *team) {
			m.sign = func(base string) []byte { return ed25519.Sign(m.taskKey, []byte(change(base))) }
		}
	}
	for _, c := range []struct {
		name   string
		change func(*team)
		want   string
	}{
		{"kid missing in key set", func(m *team) { delete(m.jwk, "kid") }, `needs its own "kid"`},
		{"list is plain JSON", func(m *team) { m.rawList = func(string) string { return `{"revoked":[]}` } }, "the revocation list is plain JSON"},
		{"list has another typ", func(m *team) { m.listHeader["typ"] = "JWT" }, `must have "typ":"kya-revocations+jwt"`},
		{"list is old", func(m *team) { m.list["iat"] = time.Now().Unix() - 300 }, "revocation list is 300 s old"},
		{"list has another member name", func(m *team) { m.list["jtis"] = m.list["revoked"]; delete(m.list, "revoked") }, `"revoked" must be a list`},
		{"list time in milliseconds", func(m *team) { m.list["iat"] = time.Now().UnixMilli() }, "seems to be in milliseconds"},
		{"passport revoked", func(m *team) { m.list["revoked"] = []any{"pp_1"} }, "this passport is on the revocation list"},
		{"issuer with a slash", func(m *team) { m.claims["iss"] = issuer + "/" }, `"iss" of the passport must be exactly`},
		{"new algorithm name", func(m *team) { m.header["alg"] = "Ed25519" }, `must have "alg":"EdDSA"`},
		{"unknown kid", func(m *team) { m.header["kid"] = "other" }, "is not in the key set"},
		{"audience is another service", func(m *team) { m.claims["aud"] = "pay.example.com" }, `"aud" of the passport must be`},
		{"times as text", func(m *team) { m.claims["exp"] = "2027-01-01T00:00:00Z" }, `"exp" of the passport must be a whole number`},
		{"not valid yet", func(m *team) { m.claims["nbf"] = time.Now().Unix() + 600 }, "the passport is not valid now"},
		{"task key missing", func(m *team) { delete(m.claims, "cnf") }, "the task key in cnf.jwk must be"},
		{"principal missing", func(m *team) { delete(kya(m), "principal") }, "kya.principal.sub is missing"},
		{"host as URL", func(m *team) { visa(m)["hosts"] = []any{"https://shop.example.com"} }, `without "https://"`},
		{"host not in visa", func(m *team) { visa(m)["hosts"] = []any{"api.llm.example"} }, "does not include"},
		{"limit as text", func(m *team) { order(m)["per_request"] = object{"value": "500", "currency": "TRY"} }, "with a number and not a string"},
		{"action twice", func(m *team) { visa(m)["actions"] = append(visa(m)["actions"].([]any), order(m)) }, `needs its own "name"`},
		{"sub-task without parents", func(m *team) { kya(m)["parent"] = "pp_0" }, "KYA-Parent-Passports must carry"},

		{"nothing signed", func(m *team) { m.headers = func(h map[string]string) { clear(h) } }, "the header KYA-Passport is missing"},
		{"agent without quotes", func(m *team) { m.agent = issuer }, "with the quotes"},
		{"passport not covered", func(m *team) {
			m.components = []string{"@method", "@authority", "@path", "signature-agent", "content-digest"}
		}, `must also cover "kya-passport"`},
		{"digest in hex", func(m *team) {
			m.digest = func(b string) string { sum := sha256.Sum256([]byte(b)); return "sha-256=" + hex.EncodeToString(sum[:]) }
		}, "not hex"},
		{"clock off", func(m *team) {
			p := m.params
			m.params = func(c int64, k string) string { return p(c-300, k) }
		}, "created is 30"},
		{"nonce missing", func(m *team) {
			m.params = func(c int64, k string) string {
				return fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, c, c+60, k)
			}
		}, "keyid and nonce must be there"},
		{"other tag", func(m *team) {
			p := m.params
			m.params = func(c int64, k string) string { return strings.Replace(p(c, k), "web-bot-auth", "kya", 1) }
		}, "it has 0"},
		{"keyid is not the thumbprint", func(m *team) {
			p := m.params
			m.params = func(c int64, _ string) string { return p(c, "task-key-1") }
		}, "keyid must be the RFC 7638 thumbprint"},
		{"signature in base64url", func(m *team) {
			m.headers = func(h map[string]string) {
				h["Signature"] = "sig1=:" + b64.EncodeToString(make([]byte, 64)) + ":"
			}
		}, "standard base64 with padding"},
		{"line break at the end", signing(func(b string) string { return b + "\n" }), "there is a line break after the last line"},
		{"hashed first", signing(func(b string) string { h := sha256.Sum256([]byte(b)); return string(h[:]) }), "the text was hashed before signing"},
		{"method in lower case", signing(func(b string) string { return strings.Replace(b, "POST", "post", 1) }), "@method is in lower case"},
		{"port in authority", signing(func(b string) string { return strings.Replace(b, host, host+":443", 1) }), "includes the default port"},
		{"something else", signing(func(b string) string { return "x" + b }), "Compare the text you sign"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newTeam()
			c.change(m)
			out, _ := m.run(t, func(address string, do func(*http.Request) (int, string)) {
				if status, body := do(m.request(address, "POST", "/api/orders", cable)); status < 400 {
					t.Errorf("the verifier accepted it: %d %s", status, body)
				}
			})
			if !strings.Contains(out, c.want) || !strings.Contains(out, "FIX") {
				t.Errorf("expected %q in:\n%s", c.want, out)
			}
			if strings.Contains(out, "secret-person") || strings.Contains(out, m.jws(m.header, m.claims)) {
				t.Error("the output contains something private")
			}
		})
	}
}

func TestGrantMistakes(t *testing.T) {
	m := newTeam()
	out, fixes := m.run(t, func(address string, do func(*http.Request) (int, string)) {
		r := m.request(address, "POST", "/api/orders", hub)
		r.Header.Set("KYA-Approval", m.grant("sha-256=:"+sha([]byte("another request"))+":"))
		do(r)
	})
	if fixes != 1 || !strings.Contains(out, "the approval grant is for another request") {
		t.Errorf("%d fixes:\n%s", fixes, out)
	}
}

// The 62 requests that both verifiers agree on. The checker must complain exactly when the sender is refused.
func TestAgreesWithSharedVectors(t *testing.T) {
	data, err := os.ReadFile("../testvectors/verification.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Now              int64
		Issuer, Audience string
		JWKS             json.RawMessage
		Revocations      string
		Cases            []struct {
			Name    string
			Request struct {
				Method, Authority, Path, Body string
				Query                         *string
				Headers                       map[string]string
			}
			Digest string `json:"request_digest"`
			Expect struct {
				Status int
				Code   string
			}
		}
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(file.Now, 0)
	setup := &report{}
	a := &authority{keys: setup.jwks(file.JWKS)}
	a.revoked = setup.revocations(file.Revocations, file.Issuer, a.keys, now)
	if setup.fixes() > 0 {
		t.Fatal(setup.findings)
	}
	// Not visible from a single request, or decided after the sender is known; the checker shows the verifier's reason.
	elsewhere := map[string]bool{"replayed": true, "delegation-invalid": true, "action-not-allowed": true, "approval-required": true,
		"amount-unknown": true, "amount-invalid": true, "currency-mismatch": true, "approval-used": true}
	compared := 0
	for _, c := range file.Cases {
		q := received{c.Request.Method, c.Request.Authority, c.Request.Path, c.Request.Headers, []byte(c.Request.Body)}
		if c.Request.Query != nil {
			q.target += "?" + *c.Request.Query
		}
		if q.digest() != c.Digest {
			t.Errorf("%s: digest differs", c.Name)
		}
		r := &report{}
		r.request(q, file.Issuer, file.Audience, a, now)
		if elsewhere[c.Expect.Code] {
			continue
		}
		compared++
		if refused := c.Expect.Status >= 400; refused != (r.fixes() > 0) {
			t.Errorf("%s: verifiers say %d %s, checker found %d problems: %v", c.Name, c.Expect.Status, c.Expect.Code, r.fixes(), r.findings)
		}
	}
	t.Logf("%d digests and %d decisions compared", len(file.Cases), compared)
}
