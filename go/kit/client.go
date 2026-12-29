package kit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Client calls the kit's API on behalf of a signed-in user, with that
// user's access token (the one Middleware verified).
type Client struct {
	Issuer string
	HTTP   *http.Client // nil = 15s timeout
	// Product and ServiceSecret sign the service's own calls (usage, from
	// a background job with no user): the product id and the secret it
	// verifies the kit's events with (`accounts webhook-secret <product>`).
	Product       string
	ServiceSecret string
}

// CheckoutRequest starts a subscription purchase. The return URLs must be
// on the service's own origins (its manifest).
type CheckoutRequest struct {
	Plan       string `json:"plan"`
	Interval   string `json:"interval"` // month | year
	SuccessURL string `json:"success_url"`
	CancelURL  string `json:"cancel_url"`
}

// Entitlements is the kit's real-time answer for the token's account and
// service.
type Entitlements struct {
	Product           string         `json:"product"`
	Plan              string         `json:"plan"`
	Status            string         `json:"status"`
	Entitlements      map[string]any `json:"entitlements"`
	CurrentPeriodEnd  *time.Time     `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd bool           `json:"cancel_at_period_end,omitempty"`
	// TrialUsed: the account has had this product before, so a checkout
	// starts no trial (one per account and product).
	TrialUsed bool `json:"trial_used"`
	// Seats and OverLimit: see Identity (real time here).
	Seats     *Seats `json:"seats,omitempty"`
	OverLimit string `json:"over_limit"`
}

// APIError is a non-2xx answer from the kit.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("kit: %d: %s", e.Status, e.Message) }

// IsSeatLimit: an invitation (or role change) was refused because every
// seat on the plan is taken — offer an upgrade (G169).
func IsSeatLimit(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == 409 && e.Message == "seat_limit"
}

// IsTooManyAccounts: CreateAccount was refused because the user already
// owns as many organisations as the kit allows.
func IsTooManyAccounts(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == 409 && e.Message == "too_many_accounts"
}

// Checkout answers the Stripe Checkout URL to redirect the buyer to.
func (c *Client) Checkout(ctx context.Context, accessToken string, in CheckoutRequest) (string, error) {
	var out struct {
		URL string `json:"url"`
	}
	err := c.call(ctx, http.MethodPost, "/api/v1/checkout", accessToken, in, &out)
	return out.URL, err
}

// BillingURL is the kit's billing page for accountID in this service
// (c.Product): plan, next payment, card, invoices and billing details, for
// owners and admins (doc 07 G193). A link to open in the browser, where the
// user's kit session carries them; with plan (and interval month or year)
// it opens on confirming the change to that plan. "" without c.Product.
func (c *Client) BillingURL(accountID, plan, interval string) string {
	if c.Product == "" || accountID == "" {
		return ""
	}
	u := strings.TrimRight(c.Issuer, "/") + "/account/organisations/" + url.PathEscape(accountID) + "/billing/" + url.PathEscape(c.Product)
	if plan != "" {
		if interval == "" {
			interval = "month"
		}
		u += "/change?" + url.Values{"plan": {plan}, "interval": {interval}}.Encode()
	}
	return u
}

// SecurityURL is the kit's page where the signed-in user changes how they
// sign in to this service (c.Product): passkeys, password, two-step
// verification, name, address and devices. A link to open in the browser;
// without a kit session there it signs them in first. returnTo is the page
// the way back leads to, on the service's own origins ("" or any other = its
// front page). "" without c.Product.
func (c *Client) SecurityURL(returnTo string) string { return c.accountURL("security", returnTo) }

// OrganisationsURL is the kit's page with the user's organisations, their
// members and settings. As SecurityURL.
func (c *Client) OrganisationsURL(returnTo string) string {
	return c.accountURL("organisations", returnTo)
}

func (c *Client) accountURL(page, returnTo string) string {
	if c.Product == "" {
		return ""
	}
	q := url.Values{"product": {c.Product}}
	if returnTo != "" {
		q.Set("return_to", returnTo)
	}
	return strings.TrimRight(c.Issuer, "/") + "/account/" + page + "?" + q.Encode()
}

// Me is the signed-in user as every service sees them.
type Me struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
	Name   string `json:"name"` // "" = not given
}

// Me answers the token's user now.
func (c *Client) Me(ctx context.Context, accessToken string) (Me, error) {
	var out Me
	err := c.call(ctx, http.MethodGet, "/api/v1/me", accessToken, nil, &out)
	return out, err
}

// SetName changes the user's name, for every service they use ("" = none,
// at most 100 characters). onlyIfEmpty hands over a name the service already
// knew, and leaves one the user has given; the answer has the name that
// applies.
func (c *Client) SetName(ctx context.Context, accessToken, name string, onlyIfEmpty bool) (Me, error) {
	var out Me
	err := c.call(ctx, http.MethodPatch, "/api/v1/me", accessToken, map[string]any{"name": name, "only_if_empty": onlyIfEmpty}, &out)
	return out, err
}

// Entitlements answers the account's plan and entitlements now.
func (c *Client) Entitlements(ctx context.Context, accessToken string) (Entitlements, error) {
	var out Entitlements
	err := c.call(ctx, http.MethodGet, "/api/v1/entitlements", accessToken, nil, &out)
	return out, err
}

func (c *Client) call(ctx context.Context, method, path, token string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Issuer, "/")+path, rd)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else { // a service call: signed with the product's secret
		if c.Product == "" || c.ServiceSecret == "" {
			return errors.New("kit: a service call needs Client.Product and Client.ServiceSecret")
		}
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		req.Header.Set("Kit-Product", c.Product)
		req.Header.Set("Kit-Signature", signService(c.ServiceSecret, time.Now(), method, req.URL.RequestURI(), b))
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e) //nolint:errcheck
		return &APIError{Status: res.StatusCode, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Account is the token's account with its members (and, for owners and
// admins, pending invitations).
type Account struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Role        string       `json:"role"` // the caller's
	Members     []Member     `json:"members"`
	Invitations []Invitation `json:"invitations,omitempty"`
	// RequireMFA: every member signs in with two steps (SetRequireMFA).
	RequireMFA bool `json:"require_mfa"`
	// BillingEmail: where invoices go (owners and admins see it).
	BillingEmail string `json:"billing_email,omitempty"`
}

type Member struct {
	UserID   string    `json:"user_id"`
	Email    string    `json:"email"`
	Name     string    `json:"name,omitempty"` // "" = not given
	Role     string    `json:"role"`           // in the account: owner | admin | member
	JoinedAt time.Time `json:"joined_at"`
	// ProductRole is the member's role in this service when it declares
	// roles (G172); ProductRoleAssigned is false while it is the default
	// for their account role.
	ProductRole         string `json:"product_role,omitempty"`
	ProductRoleAssigned bool   `json:"product_role_assigned,omitempty"`
	// MFA: the member has two-step verification on.
	MFA bool `json:"mfa"`
}

// Grant is the caller's role and permissions in this service, read from
// the kit's database at the time of the call.
type Grant struct {
	Product     string   `json:"product"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

// Can reports whether the grant includes a permission.
func (g Grant) Can(permission string) bool { return slices.Contains(g.Permissions, permission) }

type Invitation struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Product   string    `json:"product"`
	InvitedBy string    `json:"invited_by"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Account answers the token's account and its team.
func (c *Client) Account(ctx context.Context, accessToken string) (Account, error) {
	var out Account
	err := c.call(ctx, http.MethodGet, "/api/v1/account", accessToken, nil, &out)
	return out, err
}

// AccountSummary is one of the user's organisations.
type AccountSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Role    string `json:"role"`
	Current bool   `json:"current"` // the token's own
}

// Accounts answers every organisation the user belongs to (for a switcher).
// The token may be one without an organisation (VerifyUser): the list is
// then empty.
func (c *Client) Accounts(ctx context.Context, accessToken string) ([]AccountSummary, error) {
	var out struct {
		Accounts []AccountSummary `json:"accounts"`
	}
	err := c.call(ctx, http.MethodGet, "/api/v1/accounts", accessToken, nil, &out)
	return out.Accounts, err
}

// CreateAccount makes a new organisation with the user as its owner — also
// the first, for a user who has none (doc 07 D-465). Then sign the user in
// to it with its id as the account hint. IsTooManyAccounts tells when the
// user owns as many as the kit allows.
func (c *Client) CreateAccount(ctx context.Context, accessToken, name string) (AccountSummary, error) {
	var out AccountSummary
	err := c.call(ctx, http.MethodPost, "/api/v1/accounts", accessToken, map[string]string{"name": name}, &out)
	return out, err
}

// RenameAccount renames the token's account (owners and admins).
func (c *Client) RenameAccount(ctx context.Context, accessToken, name string) error {
	return c.call(ctx, http.MethodPatch, "/api/v1/account", accessToken, map[string]string{"name": name}, nil)
}

// SetRequireMFA makes two-step verification a rule for every member of
// the token's account (owners and admins). Members without it set it up at
// their next sign-in; one-step sessions are not extended.
func (c *Client) SetRequireMFA(ctx context.Context, accessToken string, required bool) error {
	return c.call(ctx, http.MethodPatch, "/api/v1/account", accessToken, map[string]bool{"require_mfa": required}, nil)
}

// SetBillingEmail sets where the organisation's invoices and receipts go
// (owners and admins; "" = the buyer's address). It may be an address
// without an account.
func (c *Client) SetBillingEmail(ctx context.Context, accessToken, email string) error {
	return c.call(ctx, http.MethodPatch, "/api/v1/account", accessToken, map[string]string{"billing_email": email}, nil)
}

// Invite mails an invitation to the token's account (owners invite any
// role; admins invite admins and members). locale is ignored: the kit's
// mails are in English.
func (c *Client) Invite(ctx context.Context, accessToken, email, role, locale string) (Invitation, error) {
	var out Invitation
	err := c.call(ctx, http.MethodPost, "/api/v1/invitations", accessToken,
		map[string]string{"email": email, "role": role, "locale": locale}, &out)
	return out, err
}

// RevokeInvitation withdraws a pending invitation.
func (c *Client) RevokeInvitation(ctx context.Context, accessToken, id string) error {
	return c.call(ctx, http.MethodDelete, "/api/v1/invitations/"+id, accessToken, nil, nil)
}

// SetRole changes a member's role.
func (c *Client) SetRole(ctx context.Context, accessToken, userID, role string) error {
	return c.call(ctx, http.MethodPatch, "/api/v1/members/"+userID, accessToken, map[string]string{"role": role}, nil)
}

// Permissions answers the caller's role and permissions in this service now
// — for an action that must not rest on a token up to 15 minutes old.
func (c *Client) Permissions(ctx context.Context, accessToken string) (Grant, error) {
	var out Grant
	err := c.call(ctx, http.MethodGet, "/api/v1/permissions", accessToken, nil, &out)
	return out, err
}

// SetProductRole assigns a member's role in this service (owners and
// admins; an admin cannot change an owner's). "" returns the member to the
// default for their account role.
func (c *Client) SetProductRole(ctx context.Context, accessToken, userID, role string) error {
	return c.call(ctx, http.MethodPatch, "/api/v1/members/"+userID+"/product-role", accessToken,
		map[string]string{"role": role}, nil)
}

// RemoveMember removes a member — with the caller's own user id, leaves.
func (c *Client) RemoveMember(ctx context.Context, accessToken, userID string) error {
	return c.call(ctx, http.MethodDelete, "/api/v1/members/"+userID, accessToken, nil, nil)
}
