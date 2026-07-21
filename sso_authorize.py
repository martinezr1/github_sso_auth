#!/usr/bin/env python3
"""
sso_authorize.py — one script to authorize a GitHub token for SSO across every
org in an enterprise, without fighting the 25-item "Configure SSO" dropdown.

It does the whole flow:
    1. loads token(s) from secrets.yaml
    2. (if >1 token) asks which token to authorize
    3. finds every org the token still needs SSO authorization for, split into:
         - enforced orgs -> GitHub mints a one-click authorize link
         - grandfathered orgs (SSO enabled but not enforced) -> reads work but
           enumeration is gated and NO link exists; must be authorized by hand in
           the token's Configure SSO dropdown
    4. opens the enforced one-click links automatically in confirmed browser
       batches (default 10 tabs at a time; you're asked). Then, for the
       grandfathered orgs, opens github.com/settings/tokens once and lists those
       orgs 20 at a time in the terminal so you can authorize each via the
       token's Configure SSO dropdown.

Why per token: SSO authorization is granted to a specific credential, not your
account. A URL generated with token A authorizes ONLY token A, so each token
needs its own pass. This script keeps them separate and makes you confirm which
token you're authorizing before opening anything.

CONFIG  (secrets.yaml next to this script)
    Multiple tokens:
        tokens:
          - name: my-first-token
            token: ghp_xxxx
          - name: my-second-token
            token: ghp_yyyy
    Or a single token:
        api_token: ghp_xxxx

    Enterprise slug (REQUIRED for generating; from github.com/enterprises/<slug>):
        enterprise: your-enterprise-slug

USAGE
    ./sso_authorize.py                 # interactive, whole flow
    ./sso_authorize.py --refresh       # re-probe the API even if a cache exists
    ./sso_authorize.py --generate-only # produce the URL cache, don't open tabs
    ./sso_authorize.py -e some-slug    # override enterprise slug

Requires: pip install requests pyyaml   (only for the generate/probe step)
"""

import os
import re
import sys
import time
import subprocess

GRAPHQL_URL = "https://api.github.com/graphql"
REST_URL = "https://api.github.com"
ENTERPRISE_SLUG = None           # set via secrets.yaml ('enterprise:') or -e <slug>
SECRETS_FILE = "secrets.yaml"
DEFAULT_TAB_BATCH = 10           # tabs opened per batch (user can override at the prompt)
MANUAL_BATCH = 20                # grandfathered orgs listed per batch in the terminal

# macOS browsers we know how to drive: display name -> (engine, .app path)
KNOWN_BROWSERS = [
    ("Google Chrome",  "chromium", "/Applications/Google Chrome.app"),
    ("Brave Browser",  "chromium", "/Applications/Brave Browser.app"),
    ("Microsoft Edge", "chromium", "/Applications/Microsoft Edge.app"),
    ("Firefox",        "firefox",  "/Applications/Firefox.app"),
    ("Safari",         "safari",   "/Applications/Safari.app"),
]


# ---------------------------------------------------------------------------
# secrets / tokens
# ---------------------------------------------------------------------------
def load_config():
    import yaml
    s = yaml.safe_load(open(SECRETS_FILE)) or {}
    toks = []
    if isinstance(s.get("tokens"), list):
        for t in s["tokens"]:
            if t.get("name") and t.get("token"):
                toks.append((str(t["name"]), t["token"]))
    elif s.get("api_token"):
        toks.append(("default", s["api_token"]))
    if not toks:
        sys.exit("No tokens in secrets.yaml (need a 'tokens:' list or 'api_token').")
    slug = s.get("enterprise") or ENTERPRISE_SLUG
    return toks, slug


def safe(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-").lower() or "token"


def cache_path(name):
    return f"sso_authorize_urls.{safe(name)}.txt"


def org_from_url(url):
    """Pull the org slug out of a one-click SSO URL
    (https://github.com/orgs/<org>/sso?...). Falls back to the raw URL."""
    m = re.search(r"/orgs/([^/?#]+)", url)
    return m.group(1) if m else url


# ---------------------------------------------------------------------------
# generation (API probing) -- only runs when there's no cache or --refresh
# ---------------------------------------------------------------------------
def _hdr(tok):
    return {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}


def _hdr_rest(tok):
    return {"Authorization": f"Bearer {tok}"}


def list_enterprise_orgs(requests, tok, slug):
    orgs, cursor = [], None
    q = ("query($s:String!,$c:String){enterprise(slug:$s){organizations"
         "(first:100,after:$c){pageInfo{hasNextPage endCursor}nodes{login}}}}")
    while True:
        r = requests.post(GRAPHQL_URL, headers=_hdr(tok),
                          json={"query": q, "variables": {"s": slug, "c": cursor}},
                          timeout=60).json()
        ent = r.get("data", {}).get("enterprise")
        if not ent:
            raise RuntimeError(str(r.get("errors")))
        conn = ent["organizations"]
        orgs += [n["login"] for n in conn["nodes"]]
        if conn["pageInfo"]["hasNextPage"]:
            cursor = conn["pageInfo"]["endCursor"]
        else:
            return sorted(orgs)


def enumerate_orgs(requests, tokens, slug):
    """Org list is token-independent; enumerate once with whichever token has
    read:enterprise."""
    for name, tok in tokens:
        try:
            orgs = list_enterprise_orgs(requests, tok, slug)
            if orgs:
                print(f"Enumerated {len(orgs)} orgs (via token '{name}').")
                return orgs
        except Exception as e:
            print(f"  (token '{name}' can't enumerate enterprise: {e})")
    sys.exit("No token could enumerate the enterprise (need read:enterprise).")


def rest_first_repo(requests, tok, org):
    """(has_repos, sample_repo_name). Uses type=all, which lists repos even when
    GraphQL enumeration is SSO-gated."""
    try:
        r = requests.get(f"{REST_URL}/orgs/{org}/repos", headers=_hdr_rest(tok),
                        params={"per_page": 1, "type": "all"}, timeout=30)
        if r.status_code == 200 and r.json():
            return True, r.json()[0]["name"]
    except Exception:
        pass
    return False, None


def org_repo_total(requests, tok, org):
    """GraphQL org-wide repo count. This is SSO-gated: it returns 0 when the
    token isn't authorized for the org's enumeration, even if the token can read
    individual repos by name.

    Returns (total, sso_url). When the token is SSO-BLOCKED for the org, GitHub
    rejects this query and attaches an X-GitHub-SSO header carrying a one-click
    authorize URL -- we return it as sso_url (None otherwise)."""
    q = "query($o:String!){organization(login:$o){repositories(first:1){totalCount}}}"
    try:
        r = requests.post(GRAPHQL_URL, headers=_hdr(tok),
                          json={"query": q, "variables": {"o": org}}, timeout=60)
        sso = r.headers.get("x-github-sso", "")
        url = sso.split("url=", 1)[1].strip() if "url=" in sso else None
        o = r.json().get("data", {}).get("organization")
        return (o["repositories"]["totalCount"] if o else 0), url
    except Exception:
        return 0, None


def header_authorize_url(requests, tok, org, repo):
    """If reading `repo` by name is SSO-BLOCKED (enforcing org, unauthorized
    token), GitHub returns an X-GitHub-SSO header with a one-click authorize URL.
    Returns that URL, or None if not blocked (grandfathered/authorized)."""
    q = 'query($o:String!,$n:String!){repository(owner:$o,name:$n){name}}'
    r = requests.post(GRAPHQL_URL, headers=_hdr(tok),
                      json={"query": q, "variables": {"o": org, "n": repo}}, timeout=60)
    sso = r.headers.get("x-github-sso", "")
    return sso.split("url=", 1)[1].strip() if "url=" in sso else None


def classify_org(requests, tok, org):
    """Decide whether `org` needs SSO authorization for this token.

    Returns (status, url):
      'authed'      -> org.repositories works (token authorized); url None
      'empty'       -> no repos visible to the token at all; url None
      'enforced'    -> gated AND reads are blocked; url = one-click nonce link
      'grandfathered' -> gated but reads are grandfathered; url = /orgs/<org>/sso
                         (open + Continue, THEN click Authorize in the token
                          dropdown -- GitHub can't mint a one-click link for these)
    """
    total, sso_url = org_repo_total(requests, tok, org)
    if total > 0:
        return "authed", None
    # Fully SSO-blocked: the gated org query itself returned the one-click link.
    if sso_url:
        return "enforced", sso_url
    # Not blocked outright -> either grandfathered (reads work) or truly empty.
    has, repo = rest_first_repo(requests, tok, org)
    if not has:
        return "empty", None
    url = header_authorize_url(requests, tok, org, repo) if repo else None
    if url:
        return "enforced", url
    return "grandfathered", f"https://github.com/orgs/{org}/sso"


def generate(token_name, token, slug, all_tokens):
    """Probe every org and split what needs authorization into two buckets:
      - enforced orgs: reads are blocked, so GitHub mints a one-click authorize
        link -> written to the openable URL cache (these get opened as tabs).
      - grandfathered orgs: reads work but org-wide enumeration is gated, and
        GitHub mints NO link. These can only be authorized by hand in the token's
        Configure SSO dropdown; there is no URL to open, so they are listed in
        the terminal only (not cached to a file, not turned into tabs).
    Returns (openable_urls, manual_orgs)."""
    import requests
    # Try the SELECTED token first; only fall back to others if it lacks
    # read:enterprise. (The org list itself is identical across tokens.)
    ordered = [(token_name, token)] + [(n, t) for n, t in all_tokens
                                       if n != token_name]
    orgs = enumerate_orgs(requests, ordered, slug)
    print(f"\nProbing {len(orgs)} orgs for token '{token_name}' ...")
    enforced, grand, authed, empty = [], [], [], []
    for i, org in enumerate(orgs, 1):
        status, url = classify_org(requests, token, org)
        if status == "enforced":
            enforced.append((org, url))
            print(f"  [{i}/{len(orgs)}] {org}: NEEDS auth (enforced -> one-click tab)")
        elif status == "grandfathered":
            grand.append(org)
            print(f"  [{i}/{len(orgs)}] {org}: NEEDS auth (grandfathered -> manual dropdown)")
        elif status == "authed":
            authed.append(org)
        else:  # 'empty' -- token reaches the org fine, but it has no repos
            empty.append(org)
        time.sleep(0.1)

    with open(cache_path(token_name), "w") as f:
        f.write(f"# token: {token_name}\n")
        f.write("# enforced orgs -- opening each link authorizes in ONE click\n")
        for _, url in enforced:
            f.write(url + "\n")
    # grandfathered orgs are shown in the terminal only -- no file is written.

    # Full accounting so every org is accounted for (the counts sum to len(orgs)).
    print(f"\n{len(orgs)} orgs total:")
    print(f"  {len(enforced):>4} enforced        -> need auth, open as one-click tabs")
    print(f"  {len(grand):>4} grandfathered   -> need auth, manual dropdown (listed in terminal)")
    print(f"  {len(authed):>4} already authorized -> nothing to do")
    print(f"  {len(empty):>4} empty (no repos)   -> nothing to authorize"
          + (f": {', '.join(empty)}" if empty else ""))
    print(f"  openable links -> {cache_path(token_name)}")
    return [u for _, u in enforced], grand


def read_cache(token_name):
    path = cache_path(token_name)
    if not os.path.isfile(path):
        return None
    urls = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


# ---------------------------------------------------------------------------
# browser launching
# ---------------------------------------------------------------------------
def installed_browsers():
    out = []
    for name, engine, app in KNOWN_BROWSERS:
        if os.path.isdir(app):
            binary = None
            macos = os.path.join(app, "Contents", "MacOS")
            if os.path.isdir(macos):
                for fn in os.listdir(macos):
                    p = os.path.join(macos, fn)
                    if os.access(p, os.X_OK) and os.path.isfile(p):
                        binary = p
                        break
            out.append((name, engine, binary))
    return out


def launch_batch(engine, binary, incognito, urls):
    devnull = subprocess.DEVNULL
    if engine == "chromium":
        args = [binary] + (["--incognito"] if incognito else []) + urls
        subprocess.Popen(args, stdout=devnull, stderr=devnull)
    elif engine == "firefox":
        if incognito:
            for u in urls:  # one URL per --private-window invocation
                subprocess.Popen([binary, "--private-window", u],
                                 stdout=devnull, stderr=devnull)
        else:
            subprocess.Popen([binary] + urls, stdout=devnull, stderr=devnull)
    elif engine == "safari":
        subprocess.Popen(["open", "-a", "Safari"] + urls,
                        stdout=devnull, stderr=devnull)


# ---------------------------------------------------------------------------
# interactive prompts
# ---------------------------------------------------------------------------
def ask_choice(prompt, options):
    print(prompt)
    for i, opt in enumerate(options, 1):
        print(f"  {i}) {opt}")
    while True:
        sel = input("Enter number: ").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(options):
            return int(sel) - 1
        print("Invalid selection.")


def ask_yes(prompt, default=False):
    d = "Y/n" if default else "y/N"
    ans = input(f"{prompt} [{d}]: ").strip().lower()
    if not ans:
        return default
    return ans.startswith("y")


def ask_int(prompt, default):
    ans = input(f"{prompt} [{default}]: ").strip()
    if not ans:
        return default
    if ans.isdigit() and int(ans) > 0:
        return int(ans)
    print(f"Not a positive number; using {default}.")
    return default


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    argv = sys.argv[1:]
    refresh = "--refresh" in argv
    generate_only = "--generate-only" in argv
    slug_override = None
    if "-e" in argv:
        i = argv.index("-e")
        slug_override = argv[i + 1] if i + 1 < len(argv) else None

    tokens, slug = load_config()
    if slug_override:
        slug = slug_override

    # 1. which token to authorize
    if len(tokens) == 1:
        tname, tval = tokens[0]
    else:
        idx = ask_choice("Which token do you want to authorize?",
                         [n for n, _ in tokens])
        tname, tval = tokens[idx]
    print(f"\nToken selected: {tname}\n")

    # 2. buckets: one-click URLs (enforced) + manual (grandfathered) org list
    urls = None if refresh else read_cache(tname)
    if urls is None:
        if not slug:
            sys.exit("No enterprise slug. Set 'enterprise: <slug>' in "
                     "secrets.yaml or pass -e <slug>. "
                     "(slug is the value in github.com/enterprises/<slug>)")
        urls, manual = generate(tname, tval, slug, tokens)
    else:
        manual = []  # grandfathered orgs are terminal-only; not cached to a file
        print(f"Using cached data for '{tname}': {len(urls)} one-click URLs. "
              "Grandfathered orgs aren't cached -- re-run with --refresh to list them.")

    if generate_only:
        print("\n--generate-only: lists written, nothing opened.")
        return
    if not urls and not manual:
        print("\nNothing to authorize for this token. Done.")
        return

    # 3. pick the browser we'll drive for everything below
    browsers = installed_browsers()
    engine = binary = bname = None
    incognito = False
    if browsers:
        bidx = ask_choice("\nWhich browser do you want to open tabs in?",
                          [b[0] for b in browsers])
        bname, engine, binary = browsers[bidx]
        incognito = ask_yes("Incognito / private window?", default=False)
        if incognito and engine == "safari":
            print("Safari can't open a Private window from the command line; "
                  "opening a normal window instead.")
            incognito = False
        print(f">>> Be signed into {bname} as the OWNER of token '{tname}'.")
    else:
        print("\nNo supported browser found; URLs will only be printed.")

    # 4. the enforced one-click URLs -- open automatically in confirmed batches.
    #    The first batch opens immediately after the batch-size prompt; each
    #    later batch waits for you to press Enter (so you can finish the current
    #    tabs first). Tabs are listed by ORG NAME, not the raw URL.
    if urls:
        print("\n" + "=" * 66)
        print(f"ONE-CLICK AUTH ({len(urls)} orgs) -- a tab opens for each; "
              "click Authorize:")
        print("=" * 66)
        if engine:
            tab_batch = ask_int("How many tabs to open per batch?", DEFAULT_TAB_BATCH)
            for n, start in enumerate(range(0, len(urls), tab_batch)):
                batch = urls[start:start + tab_batch]
                lo, hi = start + 1, start + len(batch)
                if n > 0:  # first batch opens immediately; gate the rest on Enter
                    ans = input(f"\nPress Enter to open tabs {lo}-{hi} of "
                                f"{len(urls)} (or 'q' to stop): ").strip().lower()
                    if ans == "q":
                        print("Stopped; remaining links are in the cache file.")
                        break
                launch_batch(engine, binary, incognito, batch)
                print(f"Opened tabs {lo}-{hi} of {len(urls)}:")
                for i, u in enumerate(batch, lo):
                    print(f"  {i:>3}. {org_from_url(u)}")
        else:
            for i, u in enumerate(urls, 1):
                print(f"  {i:>3}. {u}")
        print(f"\n(links saved to {cache_path(tname)})")

    # 5. the manual (grandfathered) list -- open the settings page once, then
    #    walk the org names MANUAL_BATCH at a time for the Configure SSO dropdown
    if manual:
        print("\n" + "=" * 66)
        print(f"MANUAL ({len(manual)}) -- no link exists (grandfathered token).")
        print("Authorize each via this token's 'Configure SSO' dropdown:")
        print("=" * 66)
        if engine:
            launch_batch(engine, binary, incognito,
                         ["https://github.com/settings/tokens"])
            print("Opened https://github.com/settings/tokens.")
        else:
            print("Open https://github.com/settings/tokens manually.")
        print("\nFor each org below:")
        print("  1. Open the token's 'Configure SSO' dropdown.")
        print("  2. Paste/search the org name.")
        print("  3. IMPORTANT: middle-click (or Cmd-click) 'Authorize' to OPEN")
        print("     IN A NEW TAB. Clicking it directly navigates away from the")
        print("     token page and you lose your place -- much slower.")
        for start in range(0, len(manual), MANUAL_BATCH):
            batch = manual[start:start + MANUAL_BATCH]
            print(f"\n-- orgs {start + 1}-{start + len(batch)} of {len(manual)} "
                  "(paste each, then Cmd-click Authorize -> new tab) --")
            for org in batch:
                print(f"    - {org}")
            if start + MANUAL_BATCH < len(manual):
                if not ask_yes("Show the next batch?", default=True):
                    print("Stopped before listing the rest.")
                    break

    print("\nDone.")


if __name__ == "__main__":
    main()
