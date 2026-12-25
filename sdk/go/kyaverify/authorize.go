package kyaverify

import (
	"math/big"
	"sync"
	"time"
)

// authorizer decides whether an agent may do something, for this amount (checklist item 7). Outside
// the visa is a hard no; over a limit asks for the principal's approval. Its state is in memory, so
// it is per process and starts again after a restart.
type authorizer struct {
	authority *authority
	audience  string
	now       func() time.Time

	mu            sync.Mutex
	spending      map[string]spent
	usedApprovals map[string]int64
}

type spent struct {
	total   *big.Rat
	expires int64
}

// authorize sets the amount aside while the request runs. If the service does not carry the action
// out, call release to give the money and the approval back.
func (a *authorizer) authorize(v *verified, action string, amount, serviceLimit *Money) (release func(), err error) {
	l, ok := v.passport.actions[action]
	if !ok {
		return nil, forbidden("action-not-allowed", "the visa does not include "+action)
	}
	if amount == nil && (l != (limits{}) || serviceLimit != nil) {
		return nil, forbidden("amount-unknown", "the visa limits "+action+" but the request has no amount")
	}
	if amount != nil && amount.value.Sign() < 0 {
		return nil, forbidden("amount-invalid", "the amount is negative")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().Unix()
	for k, s := range a.spending {
		if s.expires < now {
			delete(a.spending, k)
		}
	}
	for k, expires := range a.usedApprovals {
		if expires < now {
			delete(a.usedApprovals, k)
		}
	}

	key := v.passport.id + " " + action
	total := new(big.Rat)
	reason := ""
	if amount != nil {
		if s, ok := a.spending[key]; ok {
			total.Set(s.total)
		}
		total.Add(total, amount.value)
		if reason, err = overLimit(l, serviceLimit, amount, &Money{total, amount.Currency}); err != nil {
			return nil, err
		}
	}
	if reason == "" && v.changesState && a.authority.needsStepUp(v.passport.id) {
		reason = "the agent's trust score is low, so every change needs approval"
	}
	approvalID := ""
	if reason != "" {
		if v.approval == "" {
			return nil, &Rejection{403, "approval-required", reason, v.digest}
		}
		id, expires, err := a.readApproval(v, now)
		if err != nil {
			return nil, err
		}
		if _, used := a.usedApprovals[id]; used {
			return nil, forbidden("approval-used", "this approval was already used")
		}
		a.usedApprovals[id] = expires
		approvalID = id
	}
	if amount != nil {
		a.spending[key] = spent{total, v.passport.expires}
	}
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if s, ok := a.spending[key]; ok && amount != nil {
			a.spending[key] = spent{new(big.Rat).Sub(s.total, amount.value), s.expires}
		}
		delete(a.usedApprovals, approvalID)
	}, nil
}

func overLimit(l limits, serviceLimit, amount, total *Money) (string, error) {
	for _, check := range []struct {
		value, limit  *Money
		before, after string
	}{
		{amount, l.perRequest, "amount ", " exceeds the per-request limit "},
		{total, l.total, "total ", " exceeds the total limit "},
		{amount, l.approvalAbove, "amount ", " exceeds approval threshold "},
		{amount, serviceLimit, "amount ", " needs approval at this service above "},
	} {
		if check.limit == nil {
			continue
		}
		if check.limit.Currency != amount.Currency {
			return "", forbidden("currency-mismatch", "the visa's limit is in "+check.limit.Currency+", not "+amount.Currency)
		}
		if check.value.value.Cmp(check.limit.value) > 0 {
			return check.before + check.value.String() + check.after + check.limit.String(), nil
		}
	}
	return "", nil
}

func (a *authorizer) readApproval(v *verified, now int64) (id string, expires int64, err error) {
	typ, claims, err := verifyJWS(v.approval, a.authority.key)
	if err == nil {
		expires, err = claims.time("exp")
	}
	if err != nil || typ != "kya-approval+jwt" || claims.text("iss") != a.authority.issuer || !audienceMatches(claims["aud"], a.audience) ||
		claims.text("passport") != v.passport.id || claims.text("request_digest") != v.digest || claims.text("jti") == "" || now >= expires {
		return "", 0, forbidden("approval-invalid", "the approval is expired or was given for a different request")
	}
	return claims.text("jti"), expires, nil
}
