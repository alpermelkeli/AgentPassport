package kyaverify

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// minRetry limits how often made-up key ids, or an outage, can make us call the authority.
const minRetry = time.Second

// authority keeps local copies of the passport authority's keys and revocation list, so that
// verifying a request normally needs no network call.
type authority struct {
	issuer string
	maxAge time.Duration
	client *http.Client
	now    func() time.Time

	mu       sync.RWMutex
	keys     map[string]ed25519.PublicKey
	issuedAt int64
	revoked  map[string]bool
	stepUp   map[string]bool

	keyFetch, listFetch sync.Mutex
	lastKeys, lastList  time.Time
}

func (a *authority) poll(every time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		a.refreshList()
		select {
		case <-ticker.C:
		case <-stop:
			return
		}
	}
}

func (a *authority) key(id string) (ed25519.PublicKey, error) {
	key, any := a.cachedKey(id)
	if key == nil {
		a.refreshKeys(id)
		key, any = a.cachedKey(id)
	}
	if key == nil && !any {
		return nil, unavailable("authority-unavailable", "the passport authority's keys are not available")
	}
	return key, nil
}

func (a *authority) cachedKey(id string) (key ed25519.PublicKey, any bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.keys[id], len(a.keys) > 0
}

// isRevoked fails closed: without a recent list we cannot know that a passport is still good.
func (a *authority) isRevoked(id string) (bool, error) {
	if a.stale() {
		a.refreshList()
		if a.stale() {
			return false, unavailable("revocation-list-stale", "no recent revocation list is available")
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.revoked[id], nil
}

func (a *authority) needsStepUp(id string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.stepUp[id]
}

func (a *authority) stale() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.now().Unix()-a.issuedAt > int64(a.maxAge.Seconds())
}

func (a *authority) refreshKeys(wanted string) {
	a.keyFetch.Lock()
	defer a.keyFetch.Unlock()
	if key, _ := a.cachedKey(wanted); key != nil || time.Since(a.lastKeys) < minRetry {
		return
	}
	a.lastKeys = time.Now()
	body, err := a.get("/.well-known/jwks.json")
	if err != nil {
		slog.Warn("could not fetch the passport authority's keys", "error", err)
		return
	}
	set, err := parseJSON(body)
	if err != nil {
		slog.Warn("could not read the passport authority's keys", "error", err)
		return
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.list("keys") {
		m, _ := k.(map[string]any)
		if key, _, err := parseKey(m); err == nil {
			keys[object(m).text("kid")] = key
		}
	}
	a.mu.Lock()
	a.keys = keys
	a.mu.Unlock()
}

func (a *authority) refreshList() {
	a.listFetch.Lock()
	defer a.listFetch.Unlock()
	if time.Since(a.lastList) < minRetry {
		return
	}
	a.lastList = time.Now()
	if err := a.loadList(); err != nil {
		slog.Warn("could not refresh the revocation list", "error", err)
	}
}

func (a *authority) loadList() error {
	body, err := a.get("/v1/revocations")
	if err != nil {
		return err
	}
	typ, claims, err := verifyJWS(string(body), a.key)
	if err != nil {
		return err
	}
	issuedAt, err := claims.time("iat")
	if err != nil {
		return err
	}
	if typ != "kya-revocations+jwt" || claims.text("iss") != a.issuer || claims["revoked"] == nil {
		return errors.New("not a revocation list")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if issuedAt > a.now().Unix()+60 || issuedAt < a.issuedAt {
		return errors.New("revocation list is from the future or older than the current one")
	}
	a.issuedAt, a.revoked, a.stepUp = issuedAt, set(claims.list("revoked")), set(claims.list("step_up"))
	return nil
}

func set(list []any) map[string]bool {
	result := map[string]bool{}
	for _, v := range list {
		result[fmt.Sprint(v)] = true
	}
	return result
}

func (a *authority) get(path string) ([]byte, error) {
	response, err := a.client.Get(a.issuer + path)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", path, response.Status)
	}
	return io.ReadAll(io.LimitReader(response.Body, 10<<20))
}
