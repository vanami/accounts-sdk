# accounts-sdk

SDKs for services that sign in with Vanami accounts (`https://accounts.vanami.com`): sign-in,
access-token verification, entitlements and permissions, lifecycle events, usage, and the
accounts API.

| Package | Install | |
|---|---|---|
| Go | `go get github.com/vanami/accounts-sdk/go` | `go/` — package `kit` |
| TypeScript | `npm install @vanami/accounts` | `ts/` — no runtime dependencies (Web Crypto) |
| React | `npm install @vanami/accounts @vanami/accounts-react` | `react/` — `SignInButton`, `AccountMenu`, `KitProvider` |

Both SDKs make the same token checks: signature against the issuer's published keys,
issuer, audience (a token for one service is never valid at another) and expiry. A change
to one SDK's checks is made in both.

## Go

```go
v, err := kit.NewVerifier(ctx, "https://accounts.vanami.com", "mail")
http.Handle("/v1/", v.Middleware(api))
// in a handler
who, _ := kit.FromContext(r.Context()) // who.UserID, who.AccountID, who.Role
if err := kit.Require(r.Context(), "items", n); err != nil { ... }
```

## TypeScript

```ts
import { createVerifier, KitClient, verifyEvent } from "@vanami/accounts";

const verifier = await createVerifier({ issuer: "https://accounts.vanami.com", clientId: "mail" });
const identity = await verifier.verify(accessToken);
```

## A user without an organisation

A user can be signed in before they belong to any organisation (doc 07 D-465): the kit
creates none on its own. Their token has no account. `Verify` / `verify` and `Middleware`
refuse it — `ErrNoAccount` (wrapping `ErrInvalidToken`) / `NoAccountError` (a
`KitTokenError`), and `WWW-Authenticate: Bearer error="no_account"` — so a service never
keys data on an empty account by accident. Send that user to the page that creates their
first organisation, not back to sign-in. That page, and an organisation switcher, use
`VerifyUser` / `verifyUser` or `UserMiddleware`, where `AccountID` may be `""`
(`HasAccount()` / `hasAccount(id)`):

```go
http.Handle("/v1/onboarding/", v.UserMiddleware(onboarding))
// in the handler
a, err := c.CreateAccount(ctx, token, "Acme AB") // kit.IsTooManyAccounts(err)
// then sign the user in again with a.ID as the account hint
```

```ts
const who = await verifier.verifyUser(token);
if (!hasAccount(who)) {
  const a = await kit.createAccount(token, "Acme AB"); // isTooManyAccounts(e)
  // then signIn({ accountHint: a.id })
}
```

## The user's own pages

Passkeys, password, two-step verification, name, address, devices and organisations are
changed on the kit's pages, never in the service (doc 07 G180). Link to them from the account
menu; the page wears the service's look and leads back to `returnTo`, one of its own pages:

```go
c.SecurityURL("https://mail.example/profile") // c.Product's; "" = back to the front page
```

```ts
kit.securityURL("https://mail.example/profile"); // organisationsURL for the organisations
```

`Me` / `me` answers the user's id, address and name now; `SetName` / `setName` changes the name
for every service, or with `onlyIfEmpty` hands over one the service already had. A change
arrives as `user.updated` (`UserData`). The user id never changes, but the address can: find
users by the id (`sub`), not by the address.

## Vanami staff

`Identity.Staff` (Go) / `identity.staff` (TS) is true for Vanami's own people (doc 07 G179),
and only after a two-step sign-in; the kit keeps one list for every service, and an agent's
token never carries it. What staff may do is the service's decision: guard it with
`kit.RequireStaff(ctx)` / `requireStaff(identity)` (403 otherwise), and audit what they do.

## Lifecycle events

Say what the service does about **every** event the kit sends. One left out is an error (Go) or
a build failure (TypeScript), and one it does not need is ignored with the reason, which the
kit's staff pages show:

```go
events, err := kit.NewEvents(kit.Handlers{
    SubscriptionChanged: kit.On(savePlan),   // d.Suspended(): stop API keys and background work too
    ProductExpired:      kit.On(deleteLater), // the account's time here is over
    AccountDeleted:      kit.On(deleteLater),
    UserUpdated:         kit.On(saveAddress), // where the service keeps an address or a name
    MemberAdded:         kit.Ignore("members come with the token"),
    // … every field
})
mux.Handle("POST /kit/events", events.Handler(secret))
```

```ts
const events = new Events({ "account.deleted": deleteLater, "member.added": ignore("members come with the token"), /* … */ });
export const POST = (req: Request) => events.handle(secret, req);
```

Delivery is at least once and may be out of order: record the event's id **in the same
transaction as its effect** (or after it), and compare `created_at` before overwriting a plan.
After `product.expired`, keep the data when `d.Active()` / `active(d)`: an account on the free
plan has the service but is not `entitled`.

## Test the service against the kit's rules

Every service runs the same test in its own CI. It delivers signed events to the service's real
handler and then looks at the service's data: deleted when the account is deleted or its time is
over, not brought back by a late event, kept when a new plan comes, API keys and background work
stopped while the service is turned off, the newest plan kept, a failed event taken again.

```go
import "github.com/vanami/accounts-sdk/go/kittest"

func TestKit(t *testing.T) {
    kittest.Run(t, kittest.Service{Product: "mail", Secret: secret, Events: handler,
        Seed: …, HasData: …, Settle: …, Works: …, Plan: …, Break: …,
        Without: map[string]string{ /* a check it has no use for: why */ }})
}
```

```ts
import { conformance } from "@vanami/accounts/conformance";
for (const c of conformance({ product, secret, events: POST, seed, hasData, settle, works, plan, break: stop })) test(c.name, c.run);
```

A check the service neither supports nor explains fails, so a check added in a later SDK is
decided on when the SDK is upgraded.

## The product catalogue

What the service sells and who may do what, from the kit instead of a copy of the manifest
(doc 07 D-450): plans with prices, usage terms, seats and trials, entitlements, meters, roles
with their permissions, each with a name per language. Public, and cached as the kit allows
(a minute; revalidated by ETag; the last answer while the kit cannot be reached).

```go
p, err := c.Catalogue(ctx, "")                 // c.Product's
pro, _ := p.Plan("pro")
price, _ := pro.Price("year")                  // price.Amount in minor units
kit.Label(pro.Name, "sv")
// at start-up or in CI: the keys the code checks are all declared
if bad := p.Unknown(kit.Keys{Permissions: []string{"isms.write"}, Entitlements: []string{"export"}}); len(bad) > 0 {
	log.Fatalf("not in the manifest: %v", bad)
}
```

```ts
const p = await kit.catalogue();               // the client's product
label(planOf(p, "pro")!.name, "sv");
unknownKeys(p, { permissions: ["isms.write"], entitlements: ["export"] }); // [] when all are declared
```

A "Get started" button passes `prompt: "create"` to `signIn` or `authorizeURL` (in React,
`<SignInButton prompt="create">`): a new user lands on the registration form, and a
signed-in one goes straight in.

## Versions

One version for all three packages. Before 1.0, a minor version (0.x → 0.x+1) may break;
a patch never does. Services pin a version and get updates as pull requests (Dependabot),
so their own CI shows whether an update breaks them.

## Development

```sh
npm ci && npm run build && npm test        # TypeScript and React
(cd go && go vet ./... && go test ./...)   # Go
```

## Releasing

1. Set the new version in `ts/package.json` and `react/package.json`, and react's
   `@vanami/accounts` peer and dev dependency to `^<version>`. Run `npm install` and commit.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.

The release workflow checks the versions, tests, publishes both npm packages with
provenance, and tags the Go module `go/v0.2.0`. npm publishing uses trusted publishing:
each package on npmjs.com names `vanami/accounts-sdk` and `release.yml` as its trusted
publisher, so no npm token is stored in this repository.

## License

MIT
