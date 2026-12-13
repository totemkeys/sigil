APPLE_REPO := apple/password-manager-resources
APPLE_DATA := data/apple

# Generator settings for site-compat. Lowering LENGTH or SYMBOLS usually also
# needs a lower MIN_BITS, because the crate refuses weak policies.
COUNT ?= 3000
LENGTH ?= 24
SYMBOLS ?= default
MIN_BITS ?= 128
SITES ?=

.PHONY: help site-compat update-apple-data

help:
	@echo "make site-compat        check generated passwords against Apple's site rules"
	@echo "                        e.g. make site-compat LENGTH=16 SYMBOLS='!#\$$%@' MIN_BITS=64 SITES='chase.com paypal.com'"
	@echo "make update-apple-data  refresh $(APPLE_DATA) from $(APPLE_REPO)"

# SYMBOLS reaches the shell through the environment, so no symbol can break
# the recipe's quoting. $(value ...) also stops make from expanding `$`.
site-compat: export SITE_COMPAT_SYMBOLS = $(value SYMBOLS)
site-compat:
	cargo run -q --example site_compat_gen -- $(COUNT) $(LENGTH) "$$SITE_COMPAT_SYMBOLS" $(MIN_BITS) \
		| python3 scripts/site_compat.py $(addprefix --site ,$(SITES))

update-apple-data:
	@sha=$$(gh api repos/$(APPLE_REPO)/commits/main -q .sha) && \
	date=$$(gh api repos/$(APPLE_REPO)/commits/$$sha -q .commit.committer.date | cut -c1-10) && \
	base=https://raw.githubusercontent.com/$(APPLE_REPO)/$$sha && \
	curl -sfL -o $(APPLE_DATA)/password-rules.json $$base/quirks/password-rules.json && \
	curl -sfL -o $(APPLE_DATA)/LICENSE.md $$base/LICENSE.md && \
	perl -pi -e "s/^Pinned commit: .*/Pinned commit: \`$$sha\` ($$date)./" $(APPLE_DATA)/README.md && \
	echo "pinned $(APPLE_DATA) to $$sha ($$date)"
