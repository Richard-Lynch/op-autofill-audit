# AGENTS.md

- The `op` CLI cannot read per-URL autofill behaviour. Use the 1Password SDK (`onepassword-sdk`, desktop-app auth, Python 3.10+): `items.list()` overviews expose `Website.autofill_behavior` (AnywhereOnWebsite / ExactDomain / Never). Service accounts cannot see Personal vaults.
- Writing autofill back (`items.put`) is deliberately not built: it replaces the whole item. If asked to change autofill in bulk, build a dry-run `--fix` first and test it on a throwaway item.
- `main` is protected by ruleset `protect-main` (required checks `pytest (3.10)` and `pytest (3.12)`). If a CI matrix edit renames a check, update the ruleset's required contexts before opening the PR.
- Config lives in a gitignored `.env` (mode 600). Output names real items: keep it in a scratch dir; never commit or paste it publicly.
- This repo is public: commit with the noreply identity, never a personal email, and scan tracked files for private names and IDs before every push.
