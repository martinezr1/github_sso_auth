# github-sso-auth

Bulk-authorize a GitHub **classic personal access token** for **SAML SSO**
across every organization in a GitHub Enterprise — without fighting the
25-item "Configure SSO" dropdown on the token settings page.

> **macOS only.** It launches your local browser (Chrome, Brave, Edge, Firefox,
> or Safari) via macOS-specific commands. It has not been built or tested for
> Windows or Linux.

## The problem it solves

When an enterprise enforces SAML SSO, a classic PAT must be **individually
authorized for each org** before it can read that org's protected resources.
The GitHub UI only lets you do this one org at a time through a dropdown that
caps at 25 results, which is unworkable across dozens or hundreds of orgs.

This tool finds every org the token still needs authorizing for. Where GitHub
allows it (the token is blocked, so a one-click link exists), it opens the
"Authorize" page for each in confirmed batches; where it doesn't (the token is
grandfathered, so no link exists), it hands you the exact list to authorize by
hand. See *Enforced vs. Grandfathered tokens* below.

## How it works

1. Enumerates every org in the enterprise (needs `read:enterprise`).
2. For each org, it compares GitHub's org-wide repo enumeration
   (`organization.repositories`, which is SSO-gated) against what REST can see.
   If the token can see repos but enumeration returns nothing, the org needs
   authorization. It then sorts those orgs into two buckets (see below).
3. For **enforced** orgs it opens the one-click authorize links automatically,
   in browser batches (default 10 tabs at a time; set the size at the prompt).
   Each additional batch opens when you press Enter, so you can finish the
   current tabs first. Opened tabs are listed by **org name**. For
   **grandfathered** orgs it opens `github.com/settings/tokens` once and lists
   those org names in the terminal, 20 at a time, for you to authorize by hand
   via the token's Configure SSO dropdown.

The enforced one-click links are cached so re-runs are instant unless you pass
`--refresh`:

- `sso_authorize_urls.<token>.txt` — the one-click links (enforced orgs)

Grandfathered orgs are shown in the terminal only and are **not** written to a
file; re-run with `--refresh` to list them again.

## Enforced vs. Grandfathered tokens

**"Grandfathered" is a property of the *token*, not the org.** The org enforces
SAML SSO in *both* cases. What differs is **when the token was created relative
to that enforcement** — so the *same org* can land in the enforced bucket for
one of your tokens and the grandfathered bucket for another. The tool
re-computes this per token on every run.

- **Enforced (one-click)** — the token was created **after** the org began
  enforcing SAML SSO (or was otherwise never granted access). An unauthorized
  token is **blocked** from everything. Because GitHub actively rejects the
  request, it returns a one-time `X-GitHub-SSO` authorize link. The tool
  harvests that link and opens it — **one click authorizes the token**.

- **Grandfathered (manual)** — the token was created **before** the org started
  enforcing SSO, so GitHub *grandfathered in* its existing access. The token can
  still read repos it already had permission to (by name), so GitHub never
  rejects a request and therefore **never mints an authorize link**. Only the
  org-wide *enumeration* is SSO-scoped, which is why it silently returns
  nothing. With no link to open, these can be authorized **only by hand**:
  Settings → Developer settings → the token → **Configure SSO** dropdown →
  search the org name → **Authorize**. The tool lists the exact orgs, but
  cannot click for you.
  **Tip:** Cmd-click (or middle-click) **Authorize** to open it in a *new tab* —
  clicking directly navigates away from the token page and costs you your place,
  which is much slower across dozens of orgs.

> **Regenerating a grandfathered token does *not* help.** The grandfathered
> state is tied to the token's identity, not its secret value — regenerating
> keeps it grandfathered. To turn a token's grandfathered orgs into one-click
> links, create an **entirely new PAT** and authorize that instead: a fresh
> token is subject to enforcement everywhere, so every org comes back as
> one-click.

## Requirements

- macOS with one of: Google Chrome, Brave, Microsoft Edge, Firefox, Safari
- Python 3
- Dependencies: `pip install -r requirements.txt` (`requests`, `pyyaml`)
- A GitHub **classic** PAT with scopes: `read:enterprise`, `read:org`, `repo`

## Setup

```bash
pip install -r requirements.txt
cp secrets.example.yaml secrets.yaml
# edit secrets.yaml: set `enterprise:` and your token(s)
```

`secrets.yaml` is git-ignored and must never be committed.

## Usage

```bash
./sso_authorize.py                 # full interactive flow
./sso_authorize.py --refresh       # re-probe the API instead of using the cache
./sso_authorize.py --generate-only # write the lists, open/print nothing
./sso_authorize.py -e some-slug    # override the enterprise slug for one run
```

The script asks: which token (if more than one) → which browser (and whether
incognito) → how many tabs to open per batch. It opens the first batch of
enforced one-click links immediately, then each later batch when you press
Enter; for the grandfathered orgs it opens `github.com/settings/tokens` once and
lists them in the terminal 20 at a time to authorize by hand.

## Important notes

- **Authorize in the right browser session.** Sign into the browser as the
  token's **owner**. If that account is only signed in via an incognito/private
  window, choose incognito when prompted and keep that window open — closing all
  private windows drops the session. The one-click tabs open in that browser.
- **SSO authorization is per token**, not per account. Each token needs its own
  pass; the tool keeps them separate and makes you confirm which one first.
- The generated URLs are one-time authorization links tied to your token; the
  cache files are git-ignored for that reason.
