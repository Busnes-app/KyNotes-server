package orgsync

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
)

// paymentsEvery is how often at most the whole org list is read for payment states that are missing.
const paymentsEvery = time.Hour

// maxFeedBody is more than suitedir accepts of one response, so a list it takes is read whole here.
const maxFeedBody = 16 << 20

// told holds the payment states of one listing: when an org first paid, 0 for one that hasn't. An org that
// is not in it at that revision was told nothing about.
type told map[orgAt]int64

type orgAt struct {
	id       string
	revision int64
}

type toldKey struct{}

// Directory is c with a transport that also takes, from the org lists this package asks for, KyIdentity's two
// payment fields.
// ponytail: suitedir.Org doesn't have them; once it does, this file keeps only Payments.
func Directory(c suitedir.Client) suitedir.Client {
	c.HTTP = &http.Client{Timeout: 10 * time.Second, Transport: paymentReader{http.DefaultTransport}}
	return c
}

type paymentReader struct{ next http.RoundTripper }

func (p paymentReader) RoundTrip(r *http.Request) (*http.Response, error) {
	w, err := p.next.RoundTrip(r)
	into, asked := r.Context().Value(toldKey{}).(told)
	if err != nil || !asked || w.StatusCode != http.StatusOK || !strings.HasSuffix(r.URL.Path, "/api/suite/orgs") {
		return w, err
	}
	body, err := io.ReadAll(io.LimitReader(w.Body, maxFeedBody))
	if err != nil {
		w.Body.Close()
		return nil, err
	}
	w.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), w.Body), w.Body}
	var list struct {
		Orgs []struct {
			ID       string `json:"id"`
			Revision int64  `json:"revision"`
			State    string `json:"external_send"`
			Since    int64  `json:"external_send_since"`
		} `json:"orgs"`
	}
	if json.Unmarshal(body, &list) != nil {
		return w, nil // the orgs are still mirrored; these stay without a state and are asked for again
	}
	for _, o := range list.Orgs {
		switch {
		case (o.State == "ramp" || o.State == "plan") && o.Since > 0:
			into[orgAt{o.ID, o.Revision}] = o.Since
		case o.State == "none":
			into[orgAt{o.ID, o.Revision}] = 0
		}
	}
	return w, nil
}

// Payments reads the whole org list once more, at most every paymentsEvery, while KyIdentity has not told the
// payment state of an unpaid org at its present revision: it did not know the field when it listed the org, or a
// Notes server from before it took that revision. An org that KyIdentity lists no more keeps this going; it is
// one read an hour. Only the elected worker calls it. A poll may run between two of its listings.
func (p *Poller) Payments(ctx context.Context) error {
	if p.now().Before(p.payments) {
		return nil
	}
	var missing bool
	if err := p.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM orgs WHERE first_payment_at=0 AND payment_revision<revision AND status<>'deleted' AND id<>COALESCE((SELECT value FROM server_settings WHERE key='staff_org_id'),''))`).Scan(&missing); err != nil || !missing {
		return err
	}
	p.payments = p.now().Add(paymentsEvery) // counts attempts, including failures
	for since, done := int64(0), false; !done; {
		if err := p.acquire(ctx); err != nil {
			return err
		}
		var err error
		since, done, err = p.apply(ctx, since)
		p.release()
		if err != nil {
			return err
		}
	}
	return nil
}
