# LETHE v2 Tamarin Makefile.
# STATUS: DRAFT -- NOT YET MACHINE-CHECKED (tamarin-prover not available in build environment).

TAMARIN ?= tamarin-prover
THEORY  := lethe_v2.spthy
OUTPUT  := output.txt

.PHONY: verify executable check clean

verify:
	@if ! command -v "$(TAMARIN)" >/dev/null 2>&1; then \
	  echo "ERROR: $(TAMARIN) not found on PATH." >&2; \
	  echo "STATUS: DRAFT -- NOT YET MACHINE-CHECKED (tamarin-prover not available in build environment)." >&2; \
	  exit 2; \
	fi
	@echo "Using: $$($(TAMARIN) --version 2>&1 | head -n 1)"
	$(TAMARIN) --prove "$(THEORY)" 2>&1 | tee "$(OUTPUT)"
	@echo "Check per-lemma results in $(OUTPUT); do not claim verification unless every intended lemma is verified."

executable:
	@if ! command -v "$(TAMARIN)" >/dev/null 2>&1; then \
	  echo "ERROR: $(TAMARIN) not found on PATH." >&2; \
	  exit 2; \
	fi
	$(TAMARIN) --prove=executable "$(THEORY)"

check:
	@if ! command -v "$(TAMARIN)" >/dev/null 2>&1; then \
	  echo "ERROR: $(TAMARIN) not found on PATH." >&2; \
	  exit 2; \
	fi
	$(TAMARIN) "$(THEORY)"

clean:
	rm -f "$(OUTPUT)"
