package kyaverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// object reads JSON without caring about types until a value is used. Its keys are case-sensitive,
// which decoding into a Go struct would not be.
type object map[string]any

func (o object) object(key string) object { m, _ := o[key].(map[string]any); return m }
func (o object) text(key string) string   { s, _ := o[key].(string); return s }
func (o object) list(key string) []any    { l, _ := o[key].([]any); return l }

func (o object) time(key string) (int64, error) {
	n, _ := o[key].(json.Number)
	t, err := n.Int64()
	if err != nil {
		return 0, errors.New("missing claim " + key)
	}
	return t, nil
}

func parseJSON(data []byte) (object, error) {
	var o map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&o); err != nil {
		return nil, errors.New("malformed JSON")
	}
	return o, nil
}

// verifyJWS checks a compact JWS. Ed25519 is the only algorithm AgentPassport uses; trusting the
// header's choice would allow "none" or an HMAC made with the public key.
func verifyJWS(compact string, key func(id string) (ed25519.PublicKey, error)) (typ string, claims object, err error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", nil, errors.New("not a compact JWS")
	}
	var decoded [3][]byte
	for i, part := range parts {
		if decoded[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
			return "", nil, errors.New("malformed JWS")
		}
	}
	header, err := parseJSON(decoded[0])
	if err != nil {
		return "", nil, err
	}
	if _, crit := header["crit"]; crit || header.text("alg") != "EdDSA" {
		return "", nil, errors.New("unsupported JWS header")
	}
	issuerKey, err := key(header.text("kid"))
	if err != nil {
		return "", nil, err
	}
	if issuerKey == nil || !ed25519.Verify(issuerKey, []byte(parts[0]+"."+parts[1]), decoded[2]) {
		return "", nil, errors.New("not signed by the passport authority")
	}
	claims, err = parseJSON(decoded[1])
	return header.text("typ"), claims, err
}

// parseKey reads an Ed25519 JWK and returns the key with its RFC 7638 thumbprint.
func parseKey(jwk object) (ed25519.PublicKey, string, error) {
	x := jwk.text("x")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(x)
	if err != nil || len(raw) != ed25519.PublicKeySize || jwk.text("kty") != "OKP" || jwk.text("crv") != "Ed25519" {
		return nil, "", errors.New("not an Ed25519 key")
	}
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return raw, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// Money is an exact decimal amount.
type Money struct {
	value    *big.Rat
	Currency string
}

// Bounded on purpose: calculating with something like 1e999999999 would exhaust the memory.
var decimal = regexp.MustCompile(`^-?\d{1,18}(\.\d{1,12})?([eE][+-]?\d)?$`)

// ParseMoney reads a decimal number such as "450" or "299.99".
func ParseMoney(value, currency string) (*Money, error) {
	if !decimal.MatchString(value) {
		return nil, errors.New("not a valid amount")
	}
	r, ok := new(big.Rat).SetString(value)
	if !ok {
		return nil, errors.New("not a valid amount")
	}
	return &Money{r, currency}, nil
}

// Decimal returns the amount without its currency.
func (m *Money) Decimal() string {
	s := m.value.FloatString(21)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".")
}

func (m *Money) String() string { return m.Decimal() + " " + m.Currency }

func limitFrom(o object, key string) (*Money, error) {
	if o[key] == nil {
		return nil, nil
	}
	m := o.object(key)
	n, ok := m["value"].(json.Number)
	if !ok || m.text("currency") == "" {
		return nil, errors.New("malformed amount in visa")
	}
	return ParseMoney(n.String(), m.text("currency"))
}

// within reports whether a limit is at least as strict as the outer one, where nil means "no limit".
func (m *Money) within(outer *Money) bool {
	return outer == nil || m != nil && m.Currency == outer.Currency && m.value.Cmp(outer.value) <= 0
}

type limits struct{ perRequest, total, approvalAbove *Money }

type passport struct {
	id, agentID, principal, parent string
	expires                        int64
	hosts                          map[string]bool
	actions                        map[string]limits
	key                            ed25519.PublicKey
	thumbprint                     string
}

func passportFrom(claims object) (*passport, error) {
	kya := claims.object("kya")
	visa := kya.object("visa")
	p := &passport{id: claims.text("jti"), agentID: claims.text("sub"), principal: kya.object("principal").text("sub"),
		hosts: map[string]bool{}, actions: map[string]limits{}}
	if p.id == "" || p.agentID == "" || p.principal == "" || visa["hosts"] == nil || visa["actions"] == nil {
		return nil, errors.New("incomplete passport")
	}
	if parent, exists := kya["parent"]; exists && parent != nil {
		if p.parent, _ = parent.(string); p.parent == "" {
			return nil, errors.New("malformed parent")
		}
	}
	var err error
	if p.expires, err = claims.time("exp"); err != nil {
		return nil, err
	}
	for _, h := range visa.list("hosts") {
		p.hosts[fmt.Sprint(h)] = true
	}
	for _, a := range visa.list("actions") {
		m, _ := a.(map[string]any)
		action := object(m)
		name := action.text("name")
		if _, twice := p.actions[name]; twice {
			return nil, errors.New("action listed twice in visa")
		}
		var l limits
		var e1, e2, e3 error
		l.perRequest, e1 = limitFrom(action, "per_request")
		l.total, e2 = limitFrom(action, "total")
		l.approvalAbove, e3 = limitFrom(action, "approval_above")
		if err := errors.Join(e1, e2, e3); err != nil {
			return nil, err
		}
		p.actions[name] = l
	}
	p.key, p.thumbprint, err = parseKey(claims.object("cnf").object("jwk"))
	return p, err
}

// isAttenuationOf reports whether p has no right that its parent lacks.
func (p *passport) isAttenuationOf(parent *passport) bool {
	if p.principal != parent.principal || p.expires > parent.expires {
		return false
	}
	for host := range p.hosts {
		if !parent.hosts[host] {
			return false
		}
	}
	for name, l := range p.actions {
		outer, ok := parent.actions[name]
		if !ok || !l.perRequest.within(outer.perRequest) || !l.total.within(outer.total) || !l.approvalAbove.within(outer.approvalAbove) {
			return false
		}
	}
	return true
}

func audienceMatches(aud any, audience string) bool {
	if list, ok := aud.([]any); ok {
		for _, a := range list {
			if audienceMatches(a, audience) {
				return true
			}
		}
		return false
	}
	return aud == "kya:relying-parties" || aud == audience
}
