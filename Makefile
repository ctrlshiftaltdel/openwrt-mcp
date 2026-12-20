ROUTER ?= root@192.168.1.1
GO     ?= go
ARCH   ?= amd64
DIST   ?= dist
APK_BIN ?= apk

VERSION = $(shell sed -n 's/^var version = "\(.*\)"/\1/p' main.go)

# Map Go GOARCH -> OpenWrt package architecture & minimum CPU ISA.
ifeq ($(ARCH),amd64)
  PKG_ARCH ?= x86_64
  GO_ARCH_ENV = GOAMD64=v1
else ifeq ($(ARCH),arm64)
  PKG_ARCH ?= aarch64_cortex-a53
  GO_ARCH_ENV =
else
  $(error Unsupported ARCH=$(ARCH); supported: amd64, arm64)
endif

DEPLOY = ssh $(ROUTER) 'cat > $(1).new && chmod +x $(1).new && mv $(1).new $(1)'

test:
	@unformatted=$$(gofmt -l *.go); if [ -n "$$unformatted" ]; then echo "gofmt required: $$unformatted"; exit 1; fi
	$(GO) vet .
	$(GO) test -race -count=1 .
	node tests/luci.cjs

build:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO_ARCH_ENV) $(GO) build -trimpath -ldflags="-s -w" -o $(DIST)/openwrt-mcp.$(ARCH) .
	./scripts/verify-pkg.sh bin $(DIST)/openwrt-mcp.$(ARCH) $(ARCH)

ipk: build
	./mkipk.sh $(DIST)/openwrt-mcp.$(ARCH) $(VERSION) $(PKG_ARCH) $(DIST)
	./scripts/mkipk-luci.sh $(VERSION) $(DIST)
	./scripts/verify-pkg.sh ipk-core $(DIST)/openwrt-mcp_$(VERSION)_$(PKG_ARCH).ipk $(PKG_ARCH)
	./scripts/verify-pkg.sh ipk-luci $(DIST)/luci-app-openwrt-mcp_$(VERSION)_all.ipk

apk: build
	APK_BIN=$(APK_BIN) ./scripts/mkapk.sh core $(DIST)/openwrt-mcp.$(ARCH) $(VERSION) $(PKG_ARCH) $(DIST)
	APK_BIN=$(APK_BIN) ./scripts/mkapk.sh luci $(VERSION) $(DIST)
	APK_BIN=$(APK_BIN) ./scripts/verify-pkg.sh apk-core $(DIST)/openwrt-mcp-$(VERSION)-r1.$(PKG_ARCH).apk $(PKG_ARCH)
	APK_BIN=$(APK_BIN) ./scripts/verify-pkg.sh apk-luci $(DIST)/luci-app-openwrt-mcp-$(VERSION)-r1.noarch.apk noarch

checksums:
	@cd $(DIST) && rm -f SHA256SUMS && \
	HASH_CMD=$$(command -v sha256sum || echo "shasum -a 256"); \
	for f in openwrt-mcp.* *.ipk *.apk; do \
		if [ -f "$$f" ]; then $$HASH_CMD "$$f" >> SHA256SUMS; fi; \
	done

release: test
	$(MAKE) ipk ARCH=amd64 GO=$(GO) DIST=$(DIST)
	$(MAKE) ipk ARCH=arm64 GO=$(GO) DIST=$(DIST)
	@if command -v $(APK_BIN) >/dev/null 2>&1 && ( $(APK_BIN) mkpkg --help 2>&1 || true ) | grep -q 'mkpkg'; then \
		$(MAKE) apk ARCH=amd64 GO=$(GO) DIST=$(DIST) APK_BIN=$(APK_BIN); \
		$(MAKE) apk ARCH=arm64 GO=$(GO) DIST=$(DIST) APK_BIN=$(APK_BIN); \
	else \
		echo "note: '$(APK_BIN) mkpkg' unavailable locally; skipping APK build (built in CI via official OpenWrt 25.12 SDK)"; \
	fi
	$(MAKE) checksums DIST=$(DIST)

install: build
	$(call DEPLOY,/usr/bin/openwrt-mcp) < $(DIST)/openwrt-mcp.$(ARCH)
	ssh $(ROUTER) 'cat > /etc/init.d/openwrt-mcp && chmod +x /etc/init.d/openwrt-mcp' < files/etc/init.d/openwrt-mcp
	ssh $(ROUTER) '[ -f /etc/config/openwrt-mcp ] || cat > /etc/config/openwrt-mcp' < files/etc/config/openwrt-mcp
	ssh $(ROUTER) '/etc/init.d/openwrt-mcp enable && /etc/init.d/openwrt-mcp restart && sleep 1 && logread -l 5 | grep openwrt-mcp'

clean:
	rm -rf $(DIST) openwrt-mcp openwrt-mcp.* *.ipk *.apk SHA256SUMS

.PHONY: test build ipk apk checksums release install clean
