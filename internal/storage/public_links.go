package storage

import (
	"strconv"
	"time"
)

// PublicLinksAfter is how long after its org's first payment public links begin to work on the hosted
// service, as in KyDrive: a trial shares nothing with strangers. KyIdentity records a first payment once and
// never clears it; an org whose money goes back is suspended or due for deletion, and OrgServes closes its links.
const PublicLinksAfter = 7 * 24 * time.Hour

// PublicLinksOff is PublicLinks refusing, in words for the org's members.
type PublicLinksOff string

func (e PublicLinksOff) Error() string { return string(e) }

// PublicLinks is nil when public links of the org work: always in single mode; in multi mode from
// PublicLinksAfter after the first payment KyIdentity told of (orgs.first_payment_at). No recorded payment,
// or no such org, is no payment. Making a link and opening one both ask here. Whether the org is served
// at all is another question (OrgServes).
func PublicLinks(q rowQuerier, org string) error {
	var opens, now int64
	if err := q.QueryRow(`SELECT CASE WHEN COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')<>'multi' THEN 0 ELSE COALESCE((SELECT first_payment_at+`+
		strconv.Itoa(int(PublicLinksAfter.Seconds()))+` FROM orgs WHERE id=? AND first_payment_at>0),-1) END,unixepoch()`, org).Scan(&opens, &now); err != nil {
		return err
	}
	const rule = "Public links start to work 7 days after your organization's first payment"
	switch {
	case opens < 0:
		return PublicLinksOff(rule + ". No payment is recorded yet.")
	case opens > now:
		return PublicLinksOff(rule + ", on " + time.Unix(opens, 0).UTC().Format("2 January 2006 at 15:04") + " UTC.")
	}
	return nil
}
