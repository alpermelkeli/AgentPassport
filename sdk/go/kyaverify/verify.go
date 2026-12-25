package kyaverify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	clockWindow = 60
	nonceMemory = 300
	maxParents  = 5
)

// Rejection is the reason a request is not served.
type Rejection struct {
	Status int
	Code   string
	Reason string
	// RequestDigest is only set for approval-required: it is what the principal has to approve.
	RequestDigest string
}

func (r *Rejection) Error() string { return r.Code + ": " + r.Reason }

func unauthenticated(code, reason string) *Rejection {
	return &Rejection{Status: 401, Code: code, Reason: reason}
}
func forbidden(code, reason string) *Rejection {
	return &Rejection{Status: 403, Code: code, Reason: reason}
}
func unavailable(code, reason string) *Rejection {
	return &Rejection{Status: 503, Code: code, Reason: reason}
}

// orReject keeps a Rejection as it is and turns any other error into a 401 with the given code.
func orReject(err error, code string) error {
	var r *Rejection
	if errors.As(err, &r) {
		return r
	}
	return unauthenticated(code, err.Error())
}

// request is what the verifier needs to know about an HTTP request.
type request struct {
	method    string
	authority string // lower case, without the scheme's default port
	path      string // raw, still encoded
	query     *string
	headers   map[string]string // lower-case names; repeated headers joined with ", "
	body      []byte
}

// digest identifies one exact request; it is what a principal approves. The Java verifier, the
// signing proxy and the console must use the same format.
func (r *request) digest() string {
	target := r.path
	if r.query != nil {
		target += "?" + *r.query
	}
	text := strings.Join([]string{"kya-request-v1", r.method, r.authority, target, hash(r.body)}, "\n")
	return "sha-256=:" + hash([]byte(text)) + ":"
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// verified is a request whose sender is proven. What it may do is decided by authorize.
type verified struct {
	passport     *passport
	digest       string
	approval     string
	changesState bool
}

// verifier follows the design document's signature verification checklist, items 1 to 6, the host
// part of 7, and 8.
type verifier struct {
	authority          *authority
	audience           string
	requireSignedQuery bool
	now                func() time.Time

	mu          sync.Mutex
	nonces      map[string]int64
	nextCleanup int64
}

func (v *verifier) verify(r *request) (*verified, error) {
	now := v.now().Unix()

	// 1. A complete signature. Without the authority check, a request signed for another service would work here.
	sig, err := v.parseSignature(r)
	if err != nil {
		return nil, err
	}
	if r.authority != v.audience {
		return nil, unauthenticated("wrong-host", "the request was sent for "+r.authority)
	}

	// 2. Fresh, and not seen before.
	created, ok1 := sig.input.param("created").(int64)
	expires, ok2 := sig.input.param("expires").(int64)
	keyID, _ := sig.input.param("keyid").(string)
	nonce, _ := sig.input.param("nonce").(string)
	if !ok1 || !ok2 || keyID == "" || nonce == "" {
		return nil, unauthenticated("signature-invalid", "missing signature parameter")
	}
	if created < now-clockWindow || created > now+clockWindow || expires <= now {
		return nil, unauthenticated("signature-expired", "the signature is not fresh")
	}
	nonceKey := keyID + " " + nonce
	if v.seen(nonceKey) {
		return nil, replayed()
	}

	// 3. The body is the one that was signed.
	if err := checkBody(r); err != nil {
		return nil, err
	}

	// 4. A passport from our authority, valid now and meant for us.
	p, err := v.readPassport(r.headers["kya-passport"], now)
	if err != nil {
		return nil, err
	}

	// 5. Not revoked.
	if revoked, err := v.authority.isRevoked(p.id); err != nil {
		return nil, err
	} else if revoked {
		return nil, unauthenticated("passport-revoked", "the passport was revoked")
	}

	// 6. Signed with the key the passport names.
	base, err := sig.base(r)
	if err != nil {
		return nil, orReject(err, "signature-invalid")
	}
	if keyID != p.thumbprint || !ed25519.Verify(p.key, []byte(base), sig.value) {
		return nil, unauthenticated("signature-invalid", "the signature does not match the passport's task key")
	}
	// Remembered only now, so that unsigned junk can neither fill the memory nor burn someone else's nonce.
	if !v.remember(nonceKey, now) {
		return nil, replayed()
	}

	// 7. (host) The visa covers this service.
	if !p.hosts[v.audience] {
		return nil, forbidden("host-not-allowed", "the visa does not include "+v.audience)
	}

	// 8. No sub-task has more rights than its parent.
	if err := v.checkParents(p, r.headers["kya-parent-passports"], now); err != nil {
		return nil, err
	}
	return &verified{p, r.digest(), r.headers["kya-approval"], r.method != "GET" && r.method != "HEAD"}, nil
}

// checkParents reads the parents from the request, nearest first, so no network call is needed. The
// header does not have to be signed by the task: each parent is signed by the authority and named by its child.
func (v *verifier) checkParents(child *passport, header string, now int64) error {
	var parents []string
	if header != "" && child.parent != "" {
		parents = strings.Split(header, ",")
	}
	if len(parents) > maxParents {
		return unauthenticated("delegation-invalid", "the delegation chain is too long")
	}
	for _, compact := range parents {
		parent, err := v.readPassport(strings.TrimSpace(compact), now)
		if err != nil {
			return err
		}
		if parent.id != child.parent {
			return unauthenticated("delegation-invalid", "the delegation chain is broken")
		}
		if revoked, err := v.authority.isRevoked(parent.id); err != nil {
			return err
		} else if revoked {
			return unauthenticated("passport-revoked", "a parent passport was revoked")
		}
		if !child.isAttenuationOf(parent) {
			return forbidden("delegation-invalid", "a sub-task has more rights than its parent")
		}
		child = parent
	}
	if child.parent != "" {
		return unauthenticated("delegation-invalid", "the delegation chain does not reach a root passport")
	}
	return nil
}

type signature struct {
	components []string
	input      item
	value      []byte
}

func (v *verifier) parseSignature(r *request) (*signature, error) {
	for _, name := range []string{"signature-input", "signature", "signature-agent", "kya-passport"} {
		if _, ok := r.headers[name]; !ok {
			return nil, unauthenticated("signature-missing", "missing header "+name)
		}
	}
	sig, err := findSignature(r.headers["signature-input"], r.headers["signature"],
		func(i item) bool { return i.param("tag") == "web-bot-auth" })
	if err != nil {
		return nil, orReject(err, "signature-invalid")
	}
	required := []string{"@method", "@authority", "@path", "signature-agent", "kya-passport"}
	if len(r.body) > 0 {
		required = append(required, "content-digest")
	}
	if v.requireSignedQuery && r.query != nil {
		required = append(required, "@query")
	}
	for _, name := range required {
		if !slices.Contains(sig.components, name) {
			return nil, unauthenticated("signature-invalid", "the signature does not cover "+name)
		}
	}
	if agent, err := parseItem(r.headers["signature-agent"]); err != nil || agent.value != v.authority.issuer {
		return nil, unauthenticated("signature-invalid", "unknown signature agent")
	}
	return sig, nil
}

// findSignature returns the only RFC 9421 signature matching the filter.
func findSignature(inputHeader, signatureHeader string, match func(item) bool) (*signature, error) {
	inputs, err := parseDictionary(inputHeader)
	if err != nil {
		return nil, err
	}
	values, err := parseDictionary(signatureHeader)
	if err != nil {
		return nil, err
	}
	var found *member
	for i := range inputs {
		if match(inputs[i].item) {
			if found != nil {
				return nil, errors.New("more than one matching signature")
			}
			found = &inputs[i]
		}
	}
	if found == nil {
		return nil, errors.New("no matching signature")
	}
	list, ok := found.item.value.([]item)
	if !ok {
		return nil, errors.New("no matching signature")
	}
	sig := &signature{input: found.item}
	for _, e := range list {
		name, ok := e.value.(string)
		if !ok || len(e.params) > 0 || slices.Contains(sig.components, name) {
			return nil, errors.New("unsupported or duplicate component")
		}
		sig.components = append(sig.components, name)
	}
	value, _ := lookup(values, found.key)
	if sig.value, ok = value.value.([]byte); !ok {
		return nil, errors.New("no signature value for " + found.key)
	}
	if alg := found.item.param("alg"); alg != nil && alg != "ed25519" {
		return nil, errors.New("unsupported algorithm")
	}
	return sig, nil
}

// base returns the exact text that was signed (RFC 9421, section 2.5).
func (s *signature) base(r *request) (string, error) {
	var out strings.Builder
	for _, name := range s.components {
		var value string
		switch name {
		case "@method":
			value = r.method
		case "@authority":
			value = r.authority
		case "@path":
			value = r.path
		case "@query":
			value = "?"
			if r.query != nil {
				value += *r.query
			}
		default:
			var ok bool
			if value, ok = r.headers[name]; !ok {
				return "", errors.New("component " + name + " is not supported or not in the request")
			}
		}
		for i := range len(value) {
			if value[i] < 0x20 || value[i] > 0x7e {
				return "", errors.New("component " + name + " contains invalid characters")
			}
		}
		fmt.Fprintf(&out, "\"%s\": %s\n", name, value)
	}
	out.WriteString("\"@signature-params\": " + serialize(s.input))
	return out.String(), nil
}

func checkBody(r *request) error {
	header, ok := r.headers["content-digest"]
	if !ok && len(r.body) == 0 {
		return nil
	}
	if digests, err := parseDictionary(header); err == nil {
		digest, _ := lookup(digests, "sha-256")
		want, _ := digest.value.([]byte)
		got := sha256.Sum256(r.body)
		if subtle.ConstantTimeCompare(want, got[:]) == 1 {
			return nil
		}
	}
	return unauthenticated("body-mismatch", "the body does not match its Content-Digest")
}

func (v *verifier) readPassport(compact string, now int64) (*passport, error) {
	_, claims, err := verifyJWS(compact, v.authority.key)
	if err != nil {
		return nil, orReject(err, "passport-invalid")
	}
	if claims.text("iss") != v.authority.issuer || !audienceMatches(claims["aud"], v.audience) {
		return nil, unauthenticated("passport-invalid", "wrong issuer or audience")
	}
	nbf, err1 := claims.time("nbf")
	exp, err2 := claims.time("exp")
	if err := errors.Join(err1, err2); err != nil {
		return nil, orReject(err, "passport-invalid")
	}
	if now < nbf || now >= exp {
		return nil, unauthenticated("passport-expired", "the passport is not valid at this time")
	}
	p, err := passportFrom(claims)
	if err != nil {
		return nil, orReject(err, "passport-invalid")
	}
	return p, nil
}

func replayed() error { return unauthenticated("replayed", "this signed request was already used") }

func (v *verifier) seen(key string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.nonces[key]
	return ok
}

func (v *verifier) remember(key string, now int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.nonces[key]; ok {
		return false
	}
	v.nonces[key] = now + nonceMemory
	if now >= v.nextCleanup {
		v.nextCleanup = now + 30
		for k, expiry := range v.nonces {
			if expiry < now {
				delete(v.nonces, k)
			}
		}
	}
	return true
}
