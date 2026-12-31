APPLE_REPO := apple/password-manager-resources
APPLE_DATA := data/apple

# bash for `set -o pipefail`, which POSIX sh (e.g. dash) may not support.
SHELL := bash

# Generator settings for site-compat. Lowering LENGTH, SYMBOLS, or GROUPS
# usually also needs a lower MIN_BITS, because the crate refuses weak policies.
FORMAT ?= password
COUNT ?= 3000
LENGTH ?= 24
SYMBOLS ?= default
MIN_BITS ?= 128
GROUPS ?= default
SEPARATOR ?= -
UPPERCASE ?= 1
DIGITS ?= 1
SITES ?=

.PHONY: help site-compat update-apple-data

help:
	@echo "make site-compat        check generated passwords against Apple's site rules"
	@echo "                        e.g. make site-compat LENGTH=16 SYMBOLS='!#\$$%@' MIN_BITS=64 SITES='chase.com paypal.com'"
	@echo "                        e.g. make site-compat FORMAT=typeable GROUPS=6-6-7-7 COUNT=1000"
	@echo "make update-apple-data  refresh $(APPLE_DATA) from $(APPLE_REPO)"

# SYMBOLS and SEPARATOR reach the shell through the environment, so no symbol
# can break the recipe's quoting. $(value ...) also stops make from expanding
# `$`. Make exports command-line variables by expanding them, which fails on
# values like `$(`, so neither variable is exported directly.
unexport SYMBOLS SEPARATOR
site-compat: export SITE_COMPAT_SYMBOLS = $(value SYMBOLS)
site-compat: export SITE_COMPAT_SEPARATOR = $(value SEPARATOR)
site-compat:
	set -o pipefail; \
	if [ "$(FORMAT)" = "typeable" ]; then \
		cargo run -q --example site_compat_gen -- typeable $(COUNT) "$(GROUPS)" "$$SITE_COMPAT_SEPARATOR" $(UPPERCASE) $(DIGITS) $(MIN_BITS); \
	elif [ "$(FORMAT)" = "password" ]; then \
		cargo run -q --example site_compat_gen -- $(COUNT) $(LENGTH) "$$SITE_COMPAT_SYMBOLS" $(MIN_BITS); \
	else \
		echo "unknown FORMAT '$(FORMAT)' (expected 'password' or 'typeable')" >&2; exit 2; \
	fi | python3 scripts/site_compat.py $(addprefix --site ,$(SITES))

# Everything is downloaded and checked in a temporary directory first, so a
# failed refresh never leaves new rules next to stale provenance.
update-apple-data:
	@set -e; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	sha=$$(gh api repos/$(APPLE_REPO)/commits/main -q .sha); \
	date=$$(gh api repos/$(APPLE_REPO)/commits/$$sha -q .commit.committer.date | cut -c1-10); \
	test -n "$$sha" && test -n "$$date"; \
	base=https://raw.githubusercontent.com/$(APPLE_REPO)/$$sha; \
	curl -sfL -o "$$tmp/password-rules.json" "$$base/quirks/password-rules.json"; \
	curl -sfL -o "$$tmp/LICENSE.md" "$$base/LICENSE.md"; \
	python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); ok = bool(d) and all(isinstance(v.get("password-rules"), str) for v in d.values()); sys.exit(0 if ok else "unexpected rules format")' "$$tmp/password-rules.json"; \
	test -s "$$tmp/LICENSE.md"; \
	perl -p -e "s/^Pinned commit: .*/Pinned commit: \`$$sha\` ($$date)./" $(APPLE_DATA)/README.md > "$$tmp/README.md"; \
	grep -q "$$sha" "$$tmp/README.md"; \
	mv "$$tmp/password-rules.json" "$$tmp/LICENSE.md" "$$tmp/README.md" $(APPLE_DATA)/; \
	echo "pinned $(APPLE_DATA) to $$sha ($$date)"
