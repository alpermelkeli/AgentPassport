package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// received is a request as it arrived at the service.
type received struct {
	method, host, target string            // target is the raw path with its query
	headers              map[string]string // lower-case names
	body                 []byte
}

func (q received) path() string { p, _, _ := strings.Cut(q.target, "?"); return p }

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// digestText is hashed to get the request digest that a principal approves.
func (q received) digestText() string {
	return strings.Join([]string{"kya-request-v1", q.method, q.host, q.target, sha(q.body)}, "\n")
}

func (q received) digest() string { return "sha-256=:" + sha([]byte(q.digestText())) + ":" }

// split cuts at a separator, but not inside quotes or parentheses.
func split(s string, separator byte) []string {
	var parts []string
	start, depth, quoted := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == separator && depth == 0:
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

type signature struct {
	components []string
	params     map[string]string // values as written, with their quotes
	paramText  string            // everything after the label
	value      []byte
}

func (s signature) quoted(name string) string {
	v := s.params[name]
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return ""
	}
	return v[1 : len(v)-1]
}

var component = regexp.MustCompile(`^"[^"]+"$`)

func (r *report) signature(q received) *signature {
	var label, input string
	matches := 0
	for _, member := range split(q.headers["signature-input"], ',') {
		if name, value, found := strings.Cut(member, "="); found && slices.Contains(split(value, ';'), `tag="web-bot-auth"`) {
			label, input = name, value
			matches++
		}
	}
	if !r.check(matches == 1, "there is one web-bot-auth signature", "Signature-Input must have exactly one signature with ;tag=\"web-bot-auth\"; it has %d.\nExpected form: sig1=(\"@method\" \"@authority\" ...);created=...;expires=...;keyid=\"...\";nonce=\"...\";tag=\"web-bot-auth\"", matches) {
		return nil
	}
	pieces := split(input, ';')
	s := &signature{params: map[string]string{}}
	list := pieces[0]
	if !strings.HasPrefix(list, "(") || !strings.HasSuffix(list, ")") {
		r.add(fix, "the covered components in Signature-Input must be in parentheses")
		return nil
	}
	for _, c := range strings.Fields(list[1 : len(list)-1]) {
		if !component.MatchString(c) || slices.Contains(s.components, strings.Trim(c, `"`)) {
			r.add(fix, "the covered component %s must be in quotes, without parameters, and listed once", c)
			return nil
		}
		s.components = append(s.components, strings.Trim(c, `"`))
	}
	s.paramText = "(" + strings.Join(strings.Fields(list[1:len(list)-1]), " ") + ")"
	for _, p := range pieces[1:] {
		name, value, _ := strings.Cut(p, "=")
		s.params[name] = value
		s.paramText += ";" + p
	}

	required := []string{"@method", "@authority", "@path", "signature-agent", "kya-passport"}
	if len(q.body) > 0 {
		required = append(required, "content-digest")
	}
	var missing []string
	for _, name := range required {
		if !slices.Contains(s.components, name) {
			missing = append(missing, `"`+name+`"`)
		}
	}
	r.check(len(missing) == 0, "it covers all required parts", "the signature must also cover %s", strings.Join(missing, ", "))
	if strings.Contains(q.target, "?") && !slices.Contains(s.components, "@query") {
		r.add(note, "the query string is not signed. We suggest adding \"@query\" to the profile (see FORMATS.md)")
	}

	for _, member := range split(q.headers["signature"], ',') {
		name, value, _ := strings.Cut(member, "=")
		if name != label {
			continue
		}
		if len(value) > 2 && value[0] == ':' && value[len(value)-1] == ':' {
			s.value, _ = base64.StdEncoding.DecodeString(value[1 : len(value)-1])
		}
	}
	if !r.check(len(s.value) == ed25519.SignatureSize, "Signature has 64 bytes for it",
		"Signature must be %s=:<64 bytes, standard base64 with padding>: with the same label as Signature-Input", label) {
		return nil
	}
	return s
}

func (r *report) freshness(s *signature, now time.Time) {
	created, err1 := strconv.ParseInt(s.params["created"], 10, 64)
	expires, err2 := strconv.ParseInt(s.params["expires"], 10, 64)
	if r.check(err1 == nil && err2 == nil, "it has created and expires", "created and expires must be whole Unix seconds without quotes") {
		age := now.Unix() - created
		r.check(age <= 60 && age >= -60, "created is within 60 s of our clock", "created is %d s away from this computer's clock; at most 60 s are allowed", age)
		r.check(expires > now.Unix(), "it has not expired", "expires is in the past")
	}
	r.check(s.quoted("keyid") != "" && s.quoted("nonce") != "", "it has keyid and nonce", "keyid and nonce must be there, as quoted strings")
	if alg, exists := s.params["alg"]; exists && alg != `"ed25519"` {
		r.add(fix, "alg must be left out or \"ed25519\"; it is %s", alg)
	}
}

// base is the text the signing proxy has to sign (RFC 9421, section 2.5).
func (s *signature) base(q received) string {
	var out strings.Builder
	for _, name := range s.components {
		value := q.headers[name]
		switch name {
		case "@method":
			value = q.method
		case "@authority":
			value = q.host
		case "@path":
			value = q.path()
		case "@query":
			_, query, _ := strings.Cut(q.target, "?")
			value = "?" + query
		}
		fmt.Fprintf(&out, "\"%s\": %s\n", name, value)
	}
	return out.String() + "\"@signature-params\": " + s.paramText
}

// likelyMistake tries common errors and says which one explains the signature.
func (s *signature) likelyMistake(q received, key ed25519.PublicKey) string {
	base := s.base(q)
	replaced := func(name, value string) string {
		lines := strings.Split(base, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, `"`+name+`": `) {
				lines[i] = `"` + name + `": ` + value
			}
		}
		return strings.Join(lines, "\n")
	}
	hashed := sha256.Sum256([]byte(base))
	params := strings.LastIndex(base, "\"@signature-params\"")
	for _, try := range []struct{ text, mistake string }{
		{base + "\n", "there is a line break after the last line"},
		{base[:params], "the last line, \"@signature-params\", is missing"},
		{strings.ReplaceAll(base, "\n", "\r\n"), "the lines are separated by \\r\\n instead of \\n"},
		{string(hashed[:]), "the text was hashed before signing; Ed25519 signs the text itself"},
		{replaced("@path", q.target), "@path includes the query string"},
		{replaced("@method", strings.ToLower(q.method)), "@method is in lower case"},
		{replaced("@authority", q.host+":443"), "@authority includes the default port"},
		{replaced("@authority", q.host+":80"), "@authority includes the default port"},
		{replaced("signature-agent", strings.Trim(q.headers["signature-agent"], `"`)), "signature-agent was signed without its quotes"},
	} {
		if ed25519.Verify(key, []byte(try.text), s.value) {
			return "Found the reason: " + try.mistake + "."
		}
	}
	shown := base
	if p := q.headers["kya-passport"]; p != "" {
		shown = strings.ReplaceAll(shown, p, fmt.Sprintf("<the KYA-Passport header, %d characters>", len(p)))
	}
	return "Compare the text you sign with this one, line by line:\n" + shown
}

func (r *report) body(q received) {
	header, exists := q.headers["content-digest"]
	if !exists && len(q.body) == 0 {
		return
	}
	want := "sha-256=:" + sha(q.body) + ":"
	r.check(slices.Contains(split(header, ','), want), "Content-Digest matches the body",
		"Content-Digest must be %s\nIt is the SHA-256 of the body exactly as sent, in standard base64 between colons (not hex)", want)
}

// request checks everything our verifier checks up to the visa's actions, without stopping at the first problem.
func (r *report) request(q received, issuer, audience string, a *authority, now time.Time) {
	complete := true
	for _, name := range []string{"KYA-Passport", "Signature-Input", "Signature", "Signature-Agent"} {
		if q.headers[strings.ToLower(name)] == "" {
			r.add(fix, "the header %s is missing", name)
			complete = false
		}
	}
	r.check(q.host == audience, "Host is "+audience, "Host must be %q; it is %q", audience, q.host)
	if agent := q.headers["signature-agent"]; agent != "" {
		r.check(agent == `"`+issuer+`"`, "Signature-Agent names the passport authority", "Signature-Agent must be \"%s\", with the quotes; it is %s", issuer, agent)
	}
	r.body(q)

	var claims object
	if token := q.headers["kya-passport"]; token != "" {
		claims = r.passport(token, issuer, audience, a.keys, now)
	}
	jti := text(claims, "jti")
	if a.revoked[jti] {
		r.add(fix, "this passport is on the revocation list")
	}
	if a.revoked[text(child(claims, "kya"), "parent")] {
		r.add(fix, "the parent of this passport is on the revocation list, which also ends its sub-tasks")
	}
	if text(child(claims, "kya"), "parent") != "" && q.headers["kya-parent-passports"] == "" {
		r.add(fix, "this is a sub-task, so KYA-Parent-Passports must carry its parents, nearest first")
	}
	if complete {
		if s := r.signature(q); s != nil {
			r.freshness(s, now)
			jwk := child(child(claims, "cnf"), "jwk")
			raw, err := base64.RawURLEncoding.DecodeString(text(jwk, "x"))
			if err == nil && len(raw) == ed25519.PublicKeySize {
				r.check(s.quoted("keyid") == thumbprint(text(jwk, "x")), "keyid is the task key's thumbprint",
					"keyid must be the RFC 7638 thumbprint of the key in cnf.jwk: %q", thumbprint(text(jwk, "x")))
				if ed25519.Verify(raw, []byte(s.base(q)), s.value) {
					r.add(ok, "the signature is valid")
				} else {
					r.add(fix, "the signature does not match. %s", s.likelyMistake(q, raw))
				}
			}
		}
	}
	if token := q.headers["kya-approval"]; token != "" {
		r.grant(token, issuer, audience, jti, q.digest(), a.keys, now)
	}
}
