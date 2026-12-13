# Apple password rules

`password-rules.json` lists the password requirements of sites with unusual
rules (length caps, restricted symbols, required characters). The file is
copied unmodified from Apple's
[password-manager-resources](https://github.com/apple/password-manager-resources)
repository, `quirks/password-rules.json`, and is distributed under the MIT
license in `LICENSE.md`. The rule syntax is documented in that repository's
README.

Pinned commit: `82b90762ce918ccdc736a6d0631d696f3520df98` (2026-12-12).

The data covers only sites known to need special handling, so results from it
describe the strict end of the web, not sites in general.

`make site-compat` checks generated passwords against these rules, and
`make update-apple-data` refreshes the file to Apple's latest commit.
