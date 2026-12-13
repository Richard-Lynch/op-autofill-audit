# AGENTS.md

- The `op` CLI cannot read per-URL autofill behaviour. Use the 1Password SDK (`onepassword-sdk`, desktop-app auth, Python 3.10+): `items.list()` overviews expose `Website.autofill_behavior` (`AnywhereOnWebsite` / `ExactDomain` / `Never`). Service accounts cannot see Personal vaults.
- Writing autofill back (`items.put`) is deliberately not built: it replaces the whole item. Build a dry-run `--fix` and test it on a throwaway item first.
- `main` is protected by the ruleset `protect-main`. If CI check names change (matrix edits), update the ruleset's required contexts before opening the PR.
- Config lives in a gitignored `.env` (mode 600). Audit output names real items and URLs: keep it out of the repo.
