# Everything runs from this folder. Nothing is installed on this computer.
export PATH := $(HOME)/.cargo/bin:$(PATH)

CARGO ?= cargo
UI := apps/desktop
DIR ?= .

.DEFAULT_GOAL := help
.PHONY: help app demo scan build release fmt lint test check deny clean

help: ## Tampilkan daftar perintah
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  make %-9s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

app: build ## Buka aplikasi desktop
	@./target/debug/hexawall-desktop

demo: build ## Buka aplikasi desktop dan pindai file uji yang tidak berbahaya
	@dir=$$(mktemp -d) && trap 'rm -r "$$dir"' EXIT && trap 'exit 130' INT TERM && \
	printf '%s%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$$' 'EICAR-STANDARD-ANTIVIRUS' '-TEST-FILE!$$H+H*' > "$$dir/eicar.com" && \
	echo "not a program" > "$$dir/invoice.pdf.exe" && \
	echo "hello" > "$$dir/normal.txt" && \
	./target/debug/hexawall-desktop "$$dir"

scan: build ## Pindai lewat terminal, contoh: make scan DIR=~/Downloads
	@./target/debug/hexawall scan "$(DIR)"

# Frontend libraries stay inside the project folder.
$(UI)/node_modules/.package-lock.json: $(UI)/package-lock.json
	npm --prefix $(UI) ci --no-audit --no-fund
	@touch $@

$(UI)/dist/index.html: $(UI)/node_modules/.package-lock.json $(UI)/index.html $(UI)/vite.config.ts CHANGELOG.md CHANGELOG.id.md $(shell find $(UI)/src -type f)
	npm --prefix $(UI) run --silent build

# --all-targets shares compiled libraries with `make test`; without it YARA-X is built twice.
build: $(UI)/dist/index.html ## Bangun versi pengembangan
	$(CARGO) build --workspace --all-targets --locked

release: $(UI)/dist/index.html ## Bangun versi rilis yang dioptimalkan
	$(CARGO) build --release --locked -p hexawall-cli -p hexawall-worker -p hexawall-desktop

fmt: ## Rapikan format kode
	$(CARGO) fmt --all

lint: $(UI)/dist/index.html ## Periksa format, tipe, dan kualitas kode
	npm --prefix $(UI) run --silent check
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

test: $(UI)/dist/index.html ## Jalankan semua uji
	npm --prefix $(UI) --silent test
	$(CARGO) test --workspace --locked

check: lint test ## Semua pemeriksaan wajib sebelum selesai

deny: ## Periksa lisensi dan celah library (butuh cargo-deny, otomatis di CI)
	$(CARGO) deny check

clean: ## Hapus hasil build
	$(CARGO) clean
