# Known warnings in GitHub Actions

This file lists the warnings that stay in the CI and package logs.
Each warning has a source and a reason to keep it.
Do not use broad suppression to hide them.

Check date: 16 November 2026.

## Other warnings

| Warning | Source | Action |
| --- | --- | --- |
| `RUSTSEC-2024-0436` (`paste` 1.0.15) | Path: `cordiale-ui` to `rusty_av1d` 1.3.0 to `paste`. | Allowed in the audit step of `.github/workflows/ci.yml`. Remove the flag when `rusty_av1d` drops `paste`. |
| Git default branch hint | Runner output of Git helper commands. | Keep. No Cordiale command controls it. |
