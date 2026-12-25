package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

type object = map[string]any

func child(o object, key string) object { m, _ := o[key].(map[string]any); return m }
func text(o object, key string) string  { s, _ := o[key].(string); return s }

func parse(data []byte) (object, bool) {
	var o object
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return o, d.Decode(&o) == nil && o != nil
}

// thumbprint is the RFC 7638 thumbprint of an Ed25519 key.
func thumbprint(x string) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (r *report) key(what string, jwk object) ed25519.PublicKey {
	if _, private := jwk["d"]; private {
		r.add(fix, "%s contains the PRIVATE key (member \"d\"). Remove it and replace this key.", what)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text(jwk, "x"))
	if !r.check(text(jwk, "kty") == "OKP" && text(jwk, "crv") == "Ed25519" && err == nil && len(raw) == ed25519.PublicKeySize,
		what+" is an Ed25519 key",
		`%s must be {"kty":"OKP","crv":"Ed25519","x":<32 bytes, base64url without padding>}`, what) {
		return nil
	}
	return raw
}

func (r *report) jwks(body []byte) map[string]ed25519.PublicKey {
	keys := map[string]ed25519.PublicKey{}
	set, valid := parse(body)
	list, isList := set["keys"].([]any)
	if !r.check(valid && isList && len(list) > 0, "the key set has keys", `the key set must look like {"keys":[...]} and contain a key`) {
		return keys
	}
	for _, k := range list {
		jwk, _ := k.(map[string]any)
		if key := r.key("an issuer key", jwk); key != nil {
			kid := text(jwk, "kid")
			_, twice := keys[kid]
			r.check(kid != "" && !twice, "it has its own kid", "every issuer key needs its own \"kid\"")
			keys[kid] = key
		}
	}
	return keys
}

// jws checks a signed token and returns its claims, or nil if they cannot be read. typ is empty if any type is accepted.
func (r *report) jws(what, compact, typ string, keys map[string]ed25519.PublicKey) object {
	if strings.HasPrefix(strings.TrimSpace(compact), "{") {
		r.add(fix, "%s is plain JSON; it must be a signed compact JWS: header.payload.signature", what)
		return nil
	}
	if strings.TrimSpace(compact) != compact {
		r.add(fix, "%s has spaces or a line break around it; send only the token", what)
		compact = strings.TrimSpace(compact)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		r.add(fix, "%s must be a compact JWS with three parts, but it has %d", what, len(parts))
		return nil
	}
	var decoded [3][]byte
	for i, part := range parts {
		var err error
		if decoded[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
			r.add(fix, "part %d of %s is not base64url without padding (no \"+\", \"/\" or \"=\")", i+1, what)
			return nil
		}
	}
	header, ok1 := parse(decoded[0])
	claims, ok2 := parse(decoded[1])
	if !ok1 || !ok2 {
		r.add(fix, "the header and payload of %s must be JSON objects", what)
		return nil
	}
	_, crit := header["crit"]
	r.check(text(header, "alg") == "EdDSA" && !crit, what+" uses EdDSA", "%s must have \"alg\":\"EdDSA\" and no \"crit\"; its alg is %q", what, text(header, "alg"))
	if typ != "" {
		r.check(text(header, "typ") == typ, what+" has the right typ", "%s must have \"typ\":%q; it has %q", what, typ, text(header, "typ"))
	}
	key, known := keys[text(header, "kid")]
	if r.check(known, "its kid is in the key set", "the \"kid\" in the header of %s is not in the key set", what) {
		r.check(ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), decoded[2]), "its signature is valid",
			"the signature of %s is not valid for that key. Sign the ASCII text \"header.payload\" exactly as sent", what)
	}
	return claims
}

func (r *report) issuer(what string, claims object, issuer string) {
	r.check(text(claims, "iss") == issuer, what+" has the right iss", "\"iss\" of %s must be exactly %q (also no extra \"/\"); it is %q", what, issuer, text(claims, "iss"))
}

func (r *report) audience(what string, claims object, audience string) {
	list, isList := claims["aud"].([]any)
	if !isList {
		list = []any{claims["aud"]}
	}
	for _, a := range list {
		if a == "kya:relying-parties" || audience != "" && a == audience {
			r.add(ok, "%s has the right aud", what)
			return
		}
	}
	if audience == "" {
		r.add(note, "\"aud\" of %s is not \"kya:relying-parties\", so it works at the named services only", what)
		return
	}
	r.add(fix, "\"aud\" of %s must be \"kya:relying-parties\" or the service's host", what)
}

// time returns a claim in Unix seconds, or 0.
func (r *report) time(what string, claims object, name string) int64 {
	n, _ := claims[name].(json.Number)
	t, err := n.Int64()
	if err != nil {
		r.add(fix, "%q of %s must be a whole number of Unix seconds, not a string or a fraction", name, what)
		return 0
	}
	if t > 100_000_000_000 {
		r.add(fix, "%q of %s seems to be in milliseconds; use seconds", name, what)
		return 0
	}
	return t
}

func (r *report) passport(compact, issuer, audience string, keys map[string]ed25519.PublicKey, now time.Time) object {
	const what = "the passport"
	claims := r.jws(what, compact, "", keys)
	if claims == nil {
		return nil
	}
	r.issuer(what, claims, issuer)
	r.audience(what, claims, audience)
	r.check(text(claims, "jti") != "" && text(claims, "sub") != "", "it has jti and sub", "the passport needs a \"jti\" and a \"sub\"")
	nbf, exp := r.time(what, claims, "nbf"), r.time(what, claims, "exp")
	if nbf != 0 && exp != 0 {
		r.check(nbf <= now.Unix() && now.Unix() < exp, "it is valid now", "the passport is not valid now (nbf %s, exp %s, this computer's clock %s)", clock(nbf), clock(exp), clock(now.Unix()))
	}
	jwk := child(child(claims, "cnf"), "jwk")
	if r.key("the task key in cnf.jwk", jwk) != nil && text(jwk, "kid") != thumbprint(text(jwk, "x")) {
		r.add(note, "cnf.jwk.kid is not the key's RFC 7638 thumbprint, which the design asks for")
	}

	kya := child(claims, "kya")
	principal := child(kya, "principal")
	r.check(text(principal, "sub") != "", "it names a principal", "kya.principal.sub is missing")
	if text(principal, "idp") == "" {
		r.add(note, "kya.principal.idp is missing; the console needs it to know whose agent this is")
	}
	if text(child(kya, "task"), "name") == "" {
		r.add(note, "kya.task.name is missing; the console shows it")
	}
	if parent := kya["parent"]; parent != nil {
		s, isText := parent.(string)
		r.check(isText && s != "", "kya.parent names the parent", "kya.parent must be null or the parent's jti")
	}
	r.visa(child(kya, "visa"), audience)
	return claims
}

func (r *report) visa(visa object, audience string) {
	hosts, isList := visa["hosts"].([]any)
	covered := false
	r.check(isList, "the visa has hosts", "kya.visa.hosts must be a list")
	for _, h := range hosts {
		host, _ := h.(string)
		if host == "" || host != strings.ToLower(host) || strings.Contains(host, "/") {
			r.add(fix, "%q in kya.visa.hosts must be a lower-case host name without \"https://\" or a path", h)
		}
		covered = covered || host == audience
	}
	if audience != "" {
		r.check(covered, "the visa includes this service", "kya.visa.hosts does not include %q", audience)
	}

	actions, isList := visa["actions"].([]any)
	r.check(isList, "the visa has actions", "kya.visa.actions must be a list")
	seen := map[string]bool{}
	for _, a := range actions {
		action, _ := a.(map[string]any)
		name := text(action, "name")
		if name == "" || seen[name] {
			r.add(fix, "every entry in kya.visa.actions needs its own \"name\"; problem at %q", name)
		}
		seen[name] = true
		for _, limit := range []string{"per_request", "total", "approval_above"} {
			if action[limit] == nil {
				continue
			}
			value, isNumber := child(action, limit)["value"].(json.Number)
			if !isNumber || !decimal.MatchString(value.String()) || text(child(action, limit), "currency") == "" {
				r.add(fix, "%s of %q must look like {\"value\": 300, \"currency\": \"TRY\"}, with a number and not a string", limit, name)
			}
		}
	}
}

// The verifier's limits on numbers.
var decimal = regexp.MustCompile(`^-?\d{1,18}(\.\d{1,12})?([eE][+-]?\d)?$`)

func (r *report) revocations(body, issuer string, keys map[string]ed25519.PublicKey, now time.Time) map[string]bool {
	const what = "the revocation list"
	revoked := map[string]bool{}
	claims := r.jws(what, body, "kya-revocations+jwt", keys)
	if claims == nil {
		return revoked
	}
	r.issuer(what, claims, issuer)
	if iat := r.time(what, claims, "iat"); iat != 0 {
		age := now.Unix() - iat
		r.check(age <= 60 && age >= -60, "it is fresh", "the revocation list is %d s old. Services refuse every agent when it is older than 60 s, so sign a new one at least every 30 s, even if nothing changed", age)
	}
	list, isList := claims["revoked"].([]any)
	r.check(isList, "it has a revoked list", "\"revoked\" must be a list of passport jti values, and [] when it is empty")
	for _, id := range list {
		s, isText := id.(string)
		if !isText {
			r.add(fix, "\"revoked\" must contain jti strings only")
			break
		}
		revoked[s] = true
	}
	if value, exists := claims["step_up"]; !exists {
		r.add(note, "there is no \"step_up\" list yet. It is needed once the trust observer runs (score below 0.6)")
	} else if _, isList := value.([]any); !isList {
		r.add(fix, "\"step_up\" must be a list of passport jti values")
	}
	return revoked
}

var digestFormat = regexp.MustCompile(`^sha-256=:[A-Za-z0-9+/]{43}=:$`)

// grant checks an approval. passport and digest are empty if they are not known.
func (r *report) grant(compact, issuer, audience, passport, digest string, keys map[string]ed25519.PublicKey, now time.Time) {
	const what = "the approval grant"
	claims := r.jws(what, compact, "kya-approval+jwt", keys)
	if claims == nil {
		return
	}
	r.issuer(what, claims, issuer)
	r.audience(what, claims, audience)
	r.check(text(claims, "jti") != "", "it has its own jti", "the approval grant needs its own \"jti\", because it can be used once")
	if exp := r.time(what, claims, "exp"); exp != 0 {
		r.check(now.Unix() < exp, "it has not expired", "the approval grant expired at %s", clock(exp))
		if exp > now.Unix()+300 {
			r.add(note, "the approval grant is valid for more than the five minutes in the design")
		}
	}
	r.check(text(claims, "passport") != "" && (passport == "" || text(claims, "passport") == passport), "it names the passport",
		"\"passport\" of the approval grant must be the jti of the passport that sends the request")
	got := text(claims, "request_digest")
	if !digestFormat.MatchString(got) {
		r.add(fix, "\"request_digest\" of the approval grant must look like sha-256=:<base64>:, copied unchanged from the refused request")
	} else if digest != "" {
		r.check(got == digest, "it is for this request", "the approval grant is for another request.\ngrant:   %s\nrequest: %s\nThe agent must repeat the request byte for byte.", got, digest)
	}
}

func clock(unix int64) string { return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05Z") }
