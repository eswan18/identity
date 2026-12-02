package httpserver

import (
	"log"
	"time"
)

// Budget for password attempts at sign-in, per username.
//
// The per-IP limiter alone scales with the number of addresses an attacker
// has, which is the cheapest thing for them to buy (and an IPv6 /48 holds
// 65,536 of the /64s that limiter keys on). A budget per account does not:
//
//	20/min per IP per pod, unbounded per account  -> limited only by IPs bought
//	30 attempts/hour per account, however spread  -> ~263,000 a year
//
// Against a password from a breach list that is the difference between minutes
// and months; against a decent password neither gets anywhere.
//
// It is keyed on the username as typed and charged before the account is
// looked up, so it behaves the same for names that don't exist: running out
// says nothing about whether an account does, and a refused attempt costs no
// database lookup and no argon2 hash.
//
// The cost, stated plainly: anyone who knows a username can spend its budget,
// and by sending one attempt per refill interval can keep that account from
// signing in with its password for as long as they keep it up. Sessions already
// signed in are untouched, a successful sign-in or password reset refills the
// budget, and the numbers are generous enough that a person mistyping never
// meets the limit. Like mfaAttemptStore this is per process (two replicas in
// production, so twice these numbers) and resets when a pod restarts.
const (
	// passwordAttemptBurst is how many attempts a username may make in quick
	// succession: room for a run of typos or a password manager mix-up.
	passwordAttemptBurst = 10

	// passwordAttemptInterval is the sustained refill once the burst is
	// spent: one attempt every two minutes, thirty an hour.
	passwordAttemptInterval = 2 * time.Minute

	// passwordAttemptEntryTTL must exceed the time to refill the whole burst
	// (10 x 2min = 20min), or the cleanup sweep would hand an exhausted
	// username a fresh burst early. See rateLimitStore.entryTTL.
	passwordAttemptEntryTTL = 40 * time.Minute
)

// chargePasswordAttempt takes one unit of username's sign-in budget and
// reports whether there was one to take. Every attempt is charged and a
// success clears the count (clearPasswordAttempts), for the reason given at
// chargeMFAAttempt: it is the only shape that is atomic.
func (s *Server) chargePasswordAttempt(username string) bool {
	if s.passwordAttemptStore == nil {
		return true
	}
	if !s.passwordAttemptStore.getLimiter(username, rateEvery(passwordAttemptInterval), passwordAttemptBurst).Allow() {
		log.Printf("chargePasswordAttempt: sign-in attempt budget exhausted for a username")
		return false
	}
	return true
}

// clearPasswordAttempts restores username's full budget: after a successful
// sign-in, and after a password reset (which proves control of the mailbox).
func (s *Server) clearPasswordAttempts(username string) {
	if s.passwordAttemptStore == nil {
		return
	}
	s.passwordAttemptStore.forget(username)
}
