# Developer entry points. See the targets below; the reach suite runs on the node as root.
SHELL := bash
GO ?= go
BIN := bin
# Node container name; set NODE to run several harnesses side by side. Its two
# volumes are $(NODE)-docker and $(NODE)-state; the node image is shared.
NODE ?= sp-node
NODE_IMAGE := supapace-node:local
NODE_BIN := /opt/supapace/bin
# Where the node sees $(BIN) (read-only); its init installs root-owned copies into
# $(NODE_BIN), at boot and again before each suite run (`node-init.sh install-bins`).
NODE_BUILD := /opt/supapace/build
GATEWAY_IMAGE := supapace-gateway:local
# The local tag of the backup worker image; whatever it is, the archive names
# the image supapace-worker:local, as the node refers to it (likewise the gateway).
WORKER_IMAGE := supapace-worker:local
# The local tags of the wire proxy's image and of the browser harness's; their
# archives name them supapace-pgcap:local and supapace-browsers:local.
PGCAP_IMAGE := supapace-pgcap:local
BROWSERS_IMAGE := supapace-browsers:local
IMAGE_CACHE ?= $(HOME)/.cache/supapace/images
# DASH=1: a dashboard node. make images also builds the wire proxy's image and
# requires the Studio archive (make studio); make node-up gives the node a studio
# domain (STUDIO_DOMAIN) and 6 GiB, and the node loads the archives of
# $(IMAGE_CACHE)/dash, which only a dashboard node needs. The image-cache script
# reads SP_DASH for the images of the lock that only a dashboard node needs.
DASH ?=
STUDIO_DOMAIN ?= studio.test
# POOLER=1: a node with a pooler label. make images also caches the pooler's image
# into $(IMAGE_CACHE)/pool (the image-cache script reads SP_POOLER) and builds the wire
# proxy's image; make node-up gives the node the label db and 6 GiB (8 with DASH=1), the
# node loads the archives of $(IMAGE_CACHE)/pool, and the lab bridge $(NODE)-out with the
# outside client $(NODE)-client is made beside it (OUT_SUBNET, a documentation range).
POOLER ?=
# LIMITS=0: a node without the flow-limit table (supapaced init --flow-limits off): node-up
# asks this machine for the one module every node needs and tells the node; the suite's reset
# leaves the limit table's sets alone. Given on every make line that names the node, like the
# others; nothing here looks at the kernel to decide it.
LIMITS ?=
nolimits := $(filter 0,$(LIMITS))
# SVC=1: a node for the three services. make images also caches their images into
# $(IMAGE_CACHE)/svc (the image-cache script reads SP_SVC); make node-up gives the node 4 GiB
# more, the node loads the archives of $(IMAGE_CACHE)/svc and keeps the marker
# /var/lib/sp/svc, by which make reach tells the suite so (SUPAPACE_SVC=1).
SVC ?=
# DASH_FLOW=code: make reach-dash registers the suite's test issuer with the
# authorization-code flow (the node's daemon then redeems each code at the stand-in's token
# endpoint); unset or implicit: with the implicit flow. One flow for the whole run.
DASH_FLOW ?=
# The node's memory limit in GiB; node-up and node-bare refuse to start the node
# unless this machine has that and 2 GiB more available.
# make reach-dash runs the browser tests, whose container may take 4 GiB: start that
# node with NODE_MEM=8 (CI does).
NODE_MEM ?= $(shell expr $(if $(POOLER),$(if $(DASH),8,6),$(if $(DASH),6,4)) + $(if $(SVC),4,0))
ifneq ($(DASH),)
export SP_DASH := 1
endif
ifneq ($(POOLER),)
export SP_POOLER := 1
endif
ifneq ($(SVC),)
export SP_SVC := 1
endif
BROWSERS_TAR = $(IMAGE_CACHE)/browsers/supapace-browsers.tar
LOCK := internal/nodecfg/images.lock
# $(call lock_ref,KEY): name@digest of an images.lock entry; $(call lock_field,KEY,N):
# its tag (1) or digest (2).
lock_ref = $(shell sed -n 's/^ *"$(1)": *{"tag": *"\([^":]*\)[^"]*", *"digest": *"\([^"]*\)".*/\1@\2/p' $(LOCK))
lock_field = $(shell sed -n 's/^ *"$(1)": *{"tag": *"\([^"]*\)", *"digest": *"\([^"]*\)".*/\$(2)/p' $(LOCK))
# The harness base image; passed to the node Dockerfile as the build argument
# NODE_IMAGE (ARG before FROM).
NODE_BASE = $(call lock_ref,node)
# The worker image's base and pgBackRest's source archive (kept in $(IMAGE_CACHE)/src).
WORKER_BASE = $(call lock_ref,worker_base)
WORKER_SRC = $(call lock_field,worker_source,1)
WORKER_SRC_SHA256 = $(call lock_field,worker_source,2)
WORKER_SRC_URL := https://github.com/pgbackrest/pgbackrest/archive/refs/tags/release/2.58.0.tar.gz
# The object-store stand-in beside a test node, unless SP_OFFSITE=0: pulled by
# make images into this machine's Docker, never into a node. FLEET_S3=second runs
# the second implementation (images.lock s3_second) in its place.
FLEET_S3 ?= standin
S3_STANDIN_IMAGE = $(call lock_ref,s3_standin)
S3_SECOND_IMAGE = $(call lock_ref,s3_second)
S3_IMAGE = $(if $(filter second,$(FLEET_S3)),$(S3_SECOND_IMAGE),$(S3_STANDIN_IMAGE))
SP_OFFSITE ?= 1
include test/harness/s3/lab.env
# The node's lab slot: by default the node name's checksum mod 250, plus 1. Its two
# networks are 10.215.<slot>.0/25 and 10.215.<slot>.128/25, the stand-in at .10 and
# .138, the node at .5 and .133. Pass S3_SLOT=<n> (0..255) when two nodes collide.
S3_SLOT ?= $(shell printf %s '$(NODE)' | cksum | awk '{print $$1 % 250 + 1}')
S3_NET1 = 10.215.$(S3_SLOT).0/25
S3_NET2 = 10.215.$(S3_SLOT).128/25
S3_ADDR1 = 10.215.$(S3_SLOT).10
S3_ADDR2 = 10.215.$(S3_SLOT).138
S3_NODE1 = 10.215.$(S3_SLOT).5
S3_NODE2 = 10.215.$(S3_SLOT).133
S3_LAB = S3_SLOT=$(S3_SLOT) S3_NET1=$(S3_NET1) S3_NET2=$(S3_NET2) S3_ADDR1=$(S3_ADDR1) S3_ADDR2=$(S3_ADDR2) \
	S3_NODE1=$(S3_NODE1) S3_NODE2=$(S3_NODE2)
# POOLER=1: the lab bridge $(NODE)-out, a /28 of 198.51.100.0/24 chosen by the lab slot
# (pass OUT_SUBNET when two nodes collide), internal and without an address of this machine
# on it; the node at its base + 8, the outside client $(NODE)-client (the control-plane
# image running the outside helper, test/harness/outside, bound read-only and in no image) at
# base + 9 and base + 10. The node keeps the client's address in /var/lib/sp/outside and the
# lab's token (32 random bytes, also handed to the helper) in /var/lib/sp/outside.token.
OUT_SUBNET ?= 198.51.100.$(shell echo $$(( ($(S3_SLOT) % 15 + 1) * 16 )))/28
CP_IMAGE = $(call lock_ref,control_plane)
out_lab = b=$$(echo '$(OUT_SUBNET)' | cut -d/ -f1); p=$$(echo $$b | cut -d. -f1-3); o=$$(echo $$b | cut -d. -f4); \
	tok=$${TMPDIR:-/tmp}/sp-outside-$(NODE).token; \
	CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -o $(BIN)/sp-outside ./test/harness/outside/cmd/sp-outside && \
	(umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$$tok") || exit 1; \
	docker network create --label supapace.test=1 --internal -o com.docker.network.bridge.inhibit_ipv4=true \
		--subnet '$(OUT_SUBNET)' --ip-range $$p.$$o/29 $(NODE)-out >/dev/null || \
		{ echo "node: cannot create $(NODE)-out on $(OUT_SUBNET); pass another OUT_SUBNET (make node-down NODE=$(NODE) first)" >&2; exit 1; }; \
	docker run -d --name $(NODE)-client --label supapace.test=1 --network $(NODE)-out --ip $$p.$$((o + 9)) \
		--cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --memory 512m --pids-limit 1024 \
		--init --user $$(id -u):$$(id -g) -v "$(CURDIR)/$(BIN)/sp-outside:/sp-outside:ro" -v "$$tok:/token:ro" \
		--entrypoint /sp-outside $(CP_IMAGE) --listen $$p.$$((o + 9)) --source2 $$p.$$((o + 10)) --node $$p.$$((o + 8)) \
		--token-file /token >/dev/null && \
	docker exec -u 0 $(NODE)-client ip addr add $$p.$$((o + 10))/32 dev eth0 && \
	docker network connect --ip $$p.$$((o + 8)) $(NODE)-out $(NODE) && \
	docker exec $(NODE) sh -c 'echo "$$0" >/var/lib/sp/outside' $$p.$$((o + 9)) && \
	docker exec -i $(NODE) sh -c 'umask 077 && cat >/var/lib/sp/outside.token' <"$$tok"
REACH_FLAGS := -test.v -test.parallel 1
REACH_ARGS ?=

# Suite reset, run on the node before and after every reach run whatever its exit
# status: drop the drift hold and any failpoint, reload our tables, empty the limit table's
# two sets (the sources a run left counted), remove every scratch object
# labelled supapace.test=1, every probe listener a killed run left behind (they
# keep scratch namespaces alive) and the routed neighbour's veth, and the second
# source address of test 17, every alert sink a killed run left with its log
# (/run/sp-sink-*.log), and what the outside helper still holds (one reset
# request, where the node has the lab). A failed rules
# load stops at once; any other failed step fails the reset after the rest has run.
# $(1) is the supapaced binary.
reset = s=0; rm -f /run/supapace/failpoint || s=1; $(1) nft load || exit 1; \
	$(if $(nolimits),,nft flush set inet supapace_limit pool_src4 || s=1; nft flush set inet supapace_limit egress_src4 || s=1; nft flush set inet supapace_limit edge_src4 || s=1;) \
	docker ps -aq --filter label=supapace.test=1 | xargs -r docker rm -f -v || s=1; \
	docker network ls -q --filter label=supapace.test=1 | xargs -r docker network rm || s=1; \
	{ pkill -x -f "$(NODE_BIN)/sp-probe listen .*"; [ $$? -le 1 ]; } || s=1; \
	{ ! ip link show sp-nb0 >/dev/null 2>&1 || ip link del sp-nb0; } || s=1; \
	rm -f /run/supapace/drift-hold /run/sp-hold || s=1; \
	ip -o addr show to 198.51.100.7/32 | while read -r _ d _; do ip addr del 198.51.100.7/32 dev "$$d" || exit 1; done || s=1; \
	{ pkill -x -f "$(NODE_BIN)/sp-probe sink .*"; [ $$? -le 1 ]; } || s=1; rm -f /run/sp-sink-*.log || s=1; \
	[ ! -e /var/lib/sp/outside ] || wget -q -O /dev/null -T 40 --header "X-Outside-Token: $$(cat /var/lib/sp/outside.token)" \
		--post-data "{\"probe\":\"reset\"}" "http://$$(cat /var/lib/sp/outside):7071/" || s=1; \
	exit $$s

# Node tests of different packages share the node's networks, bridges and tables:
# one run at a time on a node. A target that runs node tests takes node_lock first
# (a lock file of the node's name on this host) and holds it to the end of its
# recipe line, resets included; one started meanwhile waits. Each target holds it
# over everything it does to the node: node-proof from its build of the test binary
# on, reach-reboot from the restart on. Running node tests by hand, never run several
# packages at once (go test -tags reach -p 1). A docker exec ended by ^C leaves its
# process running inside the node while the lock is already released.
node_lock = exec 9>"$${TMPDIR:-/tmp}/sp-node-tests-$(NODE).lock" && flock 9 || exit 1;

# Bracketed run on the node: reset, test binary $(3) (default reach.test) with $(1)
# as extra flags and $(2) as extra docker exec options (environment), reset. A
# failed reset fails the target, also after a passing run.
node_reach = $(node_lock) $(node_reach_run)
node_reach_run = docker exec $(NODE) /usr/local/bin/node-init.sh install-bins || exit 1; \
	docker exec $(NODE) sh -c '$(call reset,$(NODE_BIN)/supapaced)' || exit 1; \
	docker exec $(2) $(NODE) $(NODE_BIN)/$(or $(3),reach.test) $(REACH_FLAGS) $(1); s=$$?; \
	docker exec $(NODE) sh -c '$(call reset,$(NODE_BIN)/supapaced)' || exit 1; exit $$s

# $(call load_tar,ARCHIVE): loads ARCHIVE into $(NODE) unless the node has the image it
# names (its index.json, as node-init.sh reads it).
load_tar = ref=$$(tar -xOf "$(1)" index.json | sed -n 's/.*"io.containerd.image.name":"\([^"]*\)".*/\1/p'); \
	[ -n "$$ref" ] || { echo "$(1) names no image; run make images" >&2; exit 1; }; \
	docker exec $(NODE) docker image inspect "$$ref" >/dev/null 2>&1 || docker exec -i $(NODE) docker load -q < "$(1)"
# The browser harness's archive, required.
load_browsers = { test -f "$(BROWSERS_TAR)" || { echo "$(BROWSERS_TAR) is missing: run make browsers" >&2; exit 1; }; }; \
	$(call load_tar,$(BROWSERS_TAR))

.PHONY: setup build images unit gate-test node-up node-bare node-down reach reach-reboot reach-host measure measure-svc public-check \
	standin-test harness-test lab studio browsers reach-dash node-proof browser-test check-exp dist fleet-probe fleet-probe-down fleet-up fleet-down reach-fleet reach-fleet-move fleet-split-check

setup:
	git config core.hooksPath .githooks

build:
	@mkdir -p $(BIN)
	@if ls cmd/*/*.go >/dev/null 2>&1; then CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -o $(BIN)/ ./cmd/...; fi
	@# The wire proxy's two test builds; neither is in an image.
	@for tag in nopeer faulthook; do CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -tags $$tag -o $(BIN)/pgcap-$$tag ./cmd/pgcap || exit 1; done
	@if [ -d test/reach ]; then CGO_ENABLED=0 $(GO) test -c -tags reach -o $(BIN)/reach.test ./test/reach; fi

# PULL_ONLY=1 pulls the pinned images without saving archives (a host install, where this
# machine's Docker is the node's): the gateway and worker images are then left in this Docker only,
# and the stand-in is not pulled (a host install has none).
images: build
	@mkdir -p "$(IMAGE_CACHE)/src"
	scripts/cache-images.sh $(if $(PULL_ONLY),--pull-only) "$(IMAGE_CACHE)"
	@if [ -f deploy/gateway/Dockerfile ]; then \
		docker build -t $(GATEWAY_IMAGE) -f deploy/gateway/Dockerfile . \
		$(if $(PULL_ONLY),,&& scripts/cache-images.sh --save $(GATEWAY_IMAGE) supapace-gateway:local "$(IMAGE_CACHE)/supapace-gateway.tar"); \
	else echo "images: deploy/gateway/Dockerfile absent, gateway image skipped"; fi
	@# The source archive is kept only once its checksum matches images.lock; the
	@# build checks it again before unpacking it.
	@src="$(IMAGE_CACHE)/src/$(WORKER_SRC)" sum=$(patsubst sha256:%,%,$(WORKER_SRC_SHA256)); \
	echo "$$sum  $$src" | sha256sum -c --status 2>/dev/null && exit 0; \
	curl -fsSL -o "$$src.tmp" $(WORKER_SRC_URL) && echo "$$sum  $$src.tmp" | sha256sum -c --quiet && \
		mv "$$src.tmp" "$$src" || { rm -f "$$src.tmp"; echo "images: $(WORKER_SRC_URL) does not match images.lock" >&2; exit 1; }
	docker build -t $(WORKER_IMAGE) --build-arg WORKER_BASE=$(WORKER_BASE) --build-arg WORKER_SRC=$(WORKER_SRC) \
		--build-arg WORKER_SRC_SHA256=$(WORKER_SRC_SHA256) -f deploy/worker/Dockerfile "$(IMAGE_CACHE)/src"
	$(if $(PULL_ONLY),,scripts/cache-images.sh --save $(WORKER_IMAGE) supapace-worker:local "$(IMAGE_CACHE)/supapace-worker.tar")
	$(if $(PULL_ONLY),,for i in $(S3_STANDIN_IMAGE) $(S3_SECOND_IMAGE); do docker image inspect $$i >/dev/null 2>&1 || docker pull -q $$i || exit 1; done)
	@# DASH=1: the wire proxy's image, and the Studio archive make studio writes; POOLER=1:
	@# the wire proxy's image too.
	$(if $(DASH),@test -f "$(IMAGE_CACHE)/dash/supapace-studio.tar" || \
		{ echo "images: $(IMAGE_CACHE)/dash/supapace-studio.tar is missing: run make studio first" >&2; exit 1; })
	$(if $(DASH)$(POOLER),docker build -t $(PGCAP_IMAGE) -f deploy/pgcap/Dockerfile .)
	$(if $(DASH)$(POOLER),$(if $(PULL_ONLY),,mkdir -p "$(IMAGE_CACHE)/dash" && scripts/cache-images.sh --save $(PGCAP_IMAGE) supapace-pgcap:local "$(IMAGE_CACHE)/dash/supapace-pgcap.tar"))
	@# The version these archives were built from, last: make dist packs only archives of its own.
	$(if $(PULL_ONLY),,@echo "$$(git describe --tags --always --dirty)$(if $(DASH)$(POOLER), pgcap)" >"$(IMAGE_CACHE)/supapace-images.version")

# The Studio image, its archive and its build record, into $(IMAGE_CACHE)/dash
# (studio/build.sh image: many minutes, and 10 GiB available). Never part of
# make images.
studio:
	@mkdir -p "$(IMAGE_CACHE)/dash"
	IMAGE_CACHE="$(IMAGE_CACHE)/dash" studio/build.sh image

# A release for a host that builds nothing (docs/node-install.md, "From a release"):
# dist/supapace-<version>-linux-<arch>.tar from what make build and make images left (DASH=1:
# also the Studio archive of make studio; POOLER=1: the wire proxy's). It builds nothing; it
# refuses a dirty tree unless ALLOW_DIRTY=1.
dist:
	@IMAGE_CACHE="$(IMAGE_CACHE)" BIN="$(BIN)" GO="$(GO)" ALLOW_DIRTY="$(ALLOW_DIRTY)" scripts/dist.sh

# The browser harness's image and its archive. Its build fetches packages, so it
# runs where make images runs, never inside a node.
browsers:
	@mkdir -p "$(IMAGE_CACHE)/browsers"
	docker build -t $(BROWSERS_IMAGE) -f test/harness/browsers/Dockerfile test/harness/browsers
	scripts/cache-images.sh --save $(BROWSERS_IMAGE) supapace-browsers:local "$(BROWSERS_TAR)"

# The object-store client's, the replication program's and the fleet ledger's tests
# against both implementations (pulled by make images), the stand-in's run first;
# each such test is named TestStandin_*.
standin-test:
	for impl in standin second; do \
		SUPAPACE_STANDIN_TEST=1 SUPAPACE_STANDIN_S3=$$impl $(GO) test -count=1 -run '^TestStandin_' \
			./internal/s3x/ ./internal/repl/ ./internal/fleet/ || exit 1; done

# The worker's package alone runs past go test's default ten minutes under the race detector.
unit: gate-test
	$(GO) vet ./... && $(GO) vet -tags fleet ./... && $(GO) test -race -timeout 30m ./...

# End-to-end cases of the public-content gate and its hooks, in throw-away repositories.
gate-test:
	scripts/test-check-public.sh

# The experiments' kit, compiled and linted, never run: ag/exp.go vetted inside cmd/supapaced
# through the overlay ag/lab.sh builds with, and the scripts' shellcheck.
EXP = test/harness/experiments
check-exp:
	@o=$$(mktemp) && trap 'rm -f "$$o"' EXIT && \
	printf '{"Replace":{"%s/cmd/supapaced/zz_exp.go":"%s/$(EXP)/ag/exp.go"}}\n' "$(CURDIR)" "$(CURDIR)" >"$$o" && \
	$(GO) vet -tags supapace_exp -overlay "$$o" ./cmd/supapaced
	cd $(EXP) && shellcheck -s sh e2[0-8].sh lib-agent.sh && shellcheck ag/lab.sh

# Every node's tables need three kernel modules, and a full-mode node loads the tables at its
# boot: node-up stops, by one line naming every missing one and the command, on a machine whose
# running kernel has one of them neither loaded nor built in. Nothing here loads a module (a
# test node has this machine's kernel); node-bare loads no table and starts without the check.
NODE_MODULES := nf_conntrack_bridge$(if $(nolimits),, nft_connlimit nft_reject_inet)
need_modules = miss=; for m in $(NODE_MODULES); do test -e /sys/module/$$m || \
	grep -qsE "(^|/)$$(echo $$m | sed 's/_/[_-]/g')\.ko\$$" "/lib/modules/$$(cat /proc/sys/kernel/osrelease)/modules.builtin" || miss="$$miss $$m"; done; \
	[ -z "$$miss" ] || { echo "node: kernel module not loaded on this machine:$$miss (a full-mode node's tables need them); its operator runs: sudo modprobe -a$$miss$(if $(nolimits),,; or, for a node without the flow-limit table, add LIMITS=0)" >&2; exit 1; }
# The running kernel's list of built-in modules, read-only at the same path in the node, which
# sees this machine's /sys/module and not its /lib/modules: only when it is a regular file
# here, and by --mount (-v would create a missing source here, as a directory).
builtin_mount = $$(f=/lib/modules/$$(cat /proc/sys/kernel/osrelease)/modules.builtin; test -f "$$f" && echo "--mount type=bind,src=$$f,dst=$$f,readonly")
node-up: MODE := full
node-bare: MODE := bare
# Unless SP_OFFSITE=0, the object-store stand-in $(NODE)-s3 runs beside the node on two
# lab networks (test/harness/s3/setup.sh) and the node resolves its name.
# RELEASE=DIR (an absolute path): the node is given the unpacked release DIR (make dist) at
# /release instead of $(BIN) and $(IMAGE_CACHE): it checks the release, installs its binaries,
# loads its images and pulls the pinned ones (node-init.sh, SP_RELEASE).
node-up node-bare:
	@$(if $(filter full,$(MODE)),$(need_modules))
	@avail=$$(awk '/^MemAvailable:/ {print int($$2 / 1048576)}' /proc/meminfo); \
		[ "$$avail" -ge $$(($(NODE_MEM) + 2)) ] || { echo "node: $$avail GiB available; a node of $(NODE_MEM) GiB needs $$(($(NODE_MEM) + 2))" >&2; exit 1; }
	docker build --build-arg NODE_IMAGE=$(NODE_BASE) -t $(NODE_IMAGE) test/harness/node
	mkdir -p $(BIN) "$(IMAGE_CACHE)"
	docker run -d --privileged --cgroupns private --memory $(NODE_MEM)g --stop-timeout 60 --name $(NODE) -e SP_NODE_MODE=$(MODE)$(if $(nolimits), -e SP_LIMITS=0)$(if $(DASH), -e SP_STUDIO_DOMAIN=$(STUDIO_DOMAIN))$(if $(POOLER), -e POOLER=1 -e SP_POOLER_LABEL=db)$(if $(SVC), -e SVC=1) \
		$(if $(filter 0,$(SP_OFFSITE)),,--add-host $(S3_NAME):$(S3_ADDR1)) \
		$(builtin_mount) \
		-v $(NODE)-docker:/var/lib/docker -v $(NODE)-state:/var/lib/sp \
		$(if $(RELEASE),-e SP_RELEASE=1 -v "$(RELEASE)":/release:ro,-v "$(CURDIR)/$(BIN)":$(NODE_BUILD):ro -v "$(IMAGE_CACHE)":/images:ro) $(NODE_IMAGE)
	@for i in $$(seq 300); do \
		docker exec $(NODE) sh -c 'test -e /run/sp-node-ready && docker info' >/dev/null 2>&1 && exit 0; \
		if [ "$$(docker inspect -f '{{.State.Running}}' $(NODE))" != true ]; then \
			echo "node: $(NODE) stopped during boot:" >&2; docker logs --tail 20 $(NODE) >&2; exit 1; fi; \
		sleep 1; done; \
		echo "node: docker did not come up" >&2; exit 1
	@# Full mode: also wait until the daemon answers on its admin socket. A fresh node's
	@# first start initialises the control-plane database and starts it twice.
	@if [ $(MODE) = full ] && { [ -n "$(RELEASE)" ] || [ -x $(BIN)/supapaced ]; }; then \
		for i in $$(seq 240); do \
			docker exec $(NODE) $(NODE_BIN)/supapace node check 2>/dev/null | grep -q '"checks"' && exit 0; sleep 1; done; \
		echo "node: the daemon did not answer node check within 240 s:" >&2; \
		docker exec $(NODE) tail -n 20 /var/log/supapaced.log >&2; exit 1; fi
	$(if $(filter 0,$(SP_OFFSITE)),,NODE=$(NODE) NODE_IMAGE=$(NODE_IMAGE) S3_IMAGE=$(S3_IMAGE) S3_NAME=$(S3_NAME) FLEET_S3=$(FLEET_S3) $(S3_LAB) test/harness/s3/setup.sh)
	$(if $(POOLER),@$(out_lab))

# The runner's figures for a fleet on one machine (CI job fleet-probe): cores, memory and
# disk; MemAvailable before and after each of two full nodes of NODE_MEM GiB starts (each
# with its stand-in; node-up's gate wants NODE_MEM + 2 GiB available at each start) and a
# third store, the ledger's (FLEET_S3: standin or second, no network); then each container's
# memory use and peak. It prints figures and decides nothing; fleet-probe-down (also run at
# its end) removes what it started.
# FLEET_NODES names the two nodes, FLEET_LEDGER the ledger store's container (its network
# is $(FLEET_LEDGER)-net, on FLEET_LEDGER_SUBNET): set all three to run a second fleet beside
# another on one machine, on every make command line of that fleet.
# FLEET_COORD (reach-fleet, from the environment): an empty directory of mode 0700 the suite
# uses as the coordinator's and keeps, for work on the lab after the run.
FLEET_NODES ?= sp-fleet-a sp-fleet-b
FLEET_A = $(word 1,$(FLEET_NODES))
FLEET_B = $(word 2,$(FLEET_NODES))
FLEET_LEDGER ?= sp-fleet-ledger
FLEET_LEDGER_SUBNET ?= 10.215.0.0/25
fleet-probe:
	@mem() { awk '/^MemAvailable:/ {print int($$2 / 1024) " MiB"}' /proc/meminfo; }; \
	trap '$(MAKE) -s fleet-probe-down' EXIT; \
	echo "fleet-probe: $$(nproc) cores; nodes of $(NODE_MEM) GiB; the ledger's store: $(FLEET_S3)"; \
	free -m; df -h / /var/lib/docker 2>/dev/null || df -h /; \
	echo "fleet-probe: available before the first node: $$(mem)"; \
	for n in $(FLEET_NODES); do \
		$(MAKE) -s node-up NODE=$$n FLEET_S3=standin || exit 1; echo "fleet-probe: available after $$n and its stand-in: $$(mem)"; done; \
	k=$$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n'); \
	docker run -d --name $(FLEET_LEDGER) --label supapace.test=1 --network none --memory 3g --tmpfs /data:size=2g \
		$(if $(filter second,$(FLEET_S3)),-e MINIO_ROOT_USER=fleetprobe -e MINIO_ROOT_PASSWORD=$$k --entrypoint minio $(S3_SECOND_IMAGE) server /data,--entrypoint weed $(S3_STANDIN_IMAGE) mini -dir=/data -ip=127.0.0.1) \
		>/dev/null || exit 1; \
	sleep 30; \
	echo "fleet-probe: available with two nodes and three stores: $$(mem)"; free -m; \
	for c in $(FLEET_NODES) $(addsuffix -s3,$(FLEET_NODES)) $(FLEET_LEDGER); do \
		id=$$(docker inspect -f '{{.Id}}' $$c) || exit 1; \
		case $$c in *-s3|$(FLEET_LEDGER)) peak=$$(cat /sys/fs/cgroup/system.slice/docker-$$id.scope/memory.peak 2>/dev/null);; \
		*) peak=$$(docker exec $$c cat /sys/fs/cgroup/memory.peak 2>/dev/null);; esac; \
		echo "fleet-probe: $$c: in use $$(docker stats --no-stream --format '{{.MemUsage}}' $$c), peak $${peak:-unreadable} bytes"; done

fleet-probe-down:
	-@for n in $(FLEET_NODES); do $(MAKE) -s node-down NODE=$$n >/dev/null 2>&1; done; docker rm -f -v $(FLEET_LEDGER) >/dev/null 2>&1; true

# Two full nodes of one fleet and its ledger store (test/fleet, make reach-fleet): the two
# of FLEET_NODES, each with its stand-in (s3a.sp.test, s3b.sp.test), each joined to the
# other's first lab network at .7 and resolving the other's stand-in there (a peer's location
# is reachable, as for an import's fetch); then the ledger's store, FLEET_S3's implementation
# (test/harness/s3/ledger.sh), whose files the suite reads from FLEET_DIR. fleet-down removes
# it all.
FLEET_DIR ?= $(CURDIR)/$(BIN)/fleet-lab
fleet-up:
	$(MAKE) node-up NODE=$(FLEET_A) S3_NAME=s3a.sp.test FLEET_S3=standin
	$(MAKE) node-up NODE=$(FLEET_B) S3_NAME=s3b.sp.test FLEET_S3=standin
	@set -e; for x in "$(FLEET_A) $(FLEET_B) s3b.sp.test" "$(FLEET_B) $(FLEET_A) s3a.sp.test"; do set -- $$x; \
		net1=$$($(MAKE) -s lab NODE=$$2 | sed -n 's/^S3_NET1=//p'); a1=$$($(MAKE) -s lab NODE=$$2 | sed -n 's/^S3_ADDR1=//p'); \
		docker network connect --ip "$${net1%.*/*}.7" "$$2-net" "$$1"; \
		docker exec "$$1" sh -c "echo '$$a1 $$3' >>/etc/hosts"; done
	LEDGER_DIR=$(FLEET_DIR) NODE_IMAGE=$(NODE_IMAGE) LEDGER_IMAGE=$(S3_IMAGE) CLIENT_IMAGE=$(S3_SECOND_IMAGE) \
		FLEET_S3=$(FLEET_S3) LEDGER_NODES="$(FLEET_NODES)" LEDGER_C=$(FLEET_LEDGER) LEDGER_SUBNET=$(FLEET_LEDGER_SUBNET) BIN=$(BIN) \
		test/harness/s3/ledger.sh

fleet-down:
	-@for n in $(FLEET_NODES); do docker network disconnect -f $(FLEET_LEDGER)-net $$n >/dev/null 2>&1; done; \
		docker network disconnect -f $(FLEET_B)-net $(FLEET_A) >/dev/null 2>&1; docker network disconnect -f $(FLEET_A)-net $(FLEET_B) >/dev/null 2>&1; \
		docker rm -f -v $(FLEET_LEDGER) >/dev/null 2>&1; docker network rm $(FLEET_LEDGER)-net >/dev/null 2>&1; rm -rf "$(FLEET_DIR)"; true
	-$(MAKE) node-down NODE=$(FLEET_A)
	-$(MAKE) node-down NODE=$(FLEET_B)

# The fleet suite (test/fleet, tag fleet) from this machine, through the real coordinator
# ($(BIN)/supapace) and each node's channel (docker exec … supapace fleet-rpc), in two parts,
# each on a fresh lab (make fleet-up): reach-fleet runs the lab's and the ownership tests,
# reach-fleet-move the move cases. Each runs TestFleet first: it enrols the nodes every
# other test uses. FLEET_RUN_OWN and FLEET_RUN_MOVE name every other test of the package
# exactly once (make fleet-split-check, in CI's unit job). The timeouts are a part's time
# (move cases: 2.5 to 5.5 minutes each, about 80 minutes for the 19) and about 30 % more.
FLEET_RUN_OWN := TestLab|TestFleet1[0-9]_.*
FLEET_RUN_MOVE := TestFleet2x_.*
reach-fleet: FLEET_RUN = $(FLEET_RUN_OWN)
reach-fleet: FLEET_TIMEOUT = 45m
reach-fleet-move: FLEET_RUN = $(FLEET_RUN_MOVE)
reach-fleet-move: FLEET_TIMEOUT = 120m
reach-fleet reach-fleet-move: build
	for n in $(FLEET_NODES); do docker exec $$n /usr/local/bin/node-init.sh install-bins; done
	FLEET_DIR=$(FLEET_DIR) FLEET_S3=$(FLEET_S3) FLEET_NODES="$(FLEET_NODES)" FLEET_LEDGER=$(FLEET_LEDGER) SUPAPACE_BIN=$(CURDIR)/$(BIN) \
		$(GO) test -count=1 -tags fleet -timeout $(FLEET_TIMEOUT) -run '^(TestFleet|$(FLEET_RUN))$$' -v ./test/fleet/ $(REACH_ARGS)

# Every test of the fleet package but TestFleet is run by exactly one of reach-fleet and
# reach-fleet-move: a test that neither part names would never run.
fleet-split-check:
	@tests=$$($(GO) test -tags fleet -list . ./test/fleet/ | grep '^Test') || exit 1; s=0; \
	for t in $$tests; do [ "$$t" = TestFleet ] && continue; n=0; \
		echo "$$t" | grep -qE '^($(FLEET_RUN_OWN))$$' && n=$$((n + 1)); \
		echo "$$t" | grep -qE '^($(FLEET_RUN_MOVE))$$' && n=$$((n + 1)); \
		[ $$n = 1 ] || { echo "fleet-split-check: $$t is run by $$n of reach-fleet, reach-fleet-move" >&2; s=1; }; done; \
	[ $$s = 0 ] && echo "fleet-split-check: $$(echo $$tests | wc -w) tests, each run by one part"

# Volumes go too: a kept Docker volume would leave stale proj-* networks behind. The
# stand-in's lab first: the node leaves both networks, then the stand-in and the networks go.
node-down:
	-@for n in $(NODE)-net $(NODE)-net2; do docker network disconnect -f $$n $(NODE) >/dev/null 2>&1; done; \
		docker rm -f -v $(NODE)-s3 >/dev/null 2>&1; docker network rm $(NODE)-net $(NODE)-net2 >/dev/null 2>&1; true
	-@docker network disconnect -f $(NODE)-out $(NODE) >/dev/null 2>&1; docker rm -f -v $(NODE)-client >/dev/null 2>&1; \
		docker network rm $(NODE)-out >/dev/null 2>&1; rm -f "$${TMPDIR:-/tmp}/sp-outside-$(NODE).token"; true
	-docker rm -f $(NODE)
	-docker volume rm $(NODE)-docker $(NODE)-state

# With the node's stand-in present the suite is told so (SUPAPACE_STANDIN=1): a test
# that needs it then fails instead of skipping.
# SUPAPACE_BACKUP, when set, is passed on as set: =1 runs the backup tests instead of skipping
# them (reach, reach-dash, reach-reboot). SUPAPACE_LAYOUT likewise: =1 creates the suite's
# projects at layout 1 (without backups) instead of the default, 2; the backup tests then fail.
backup_env = $(if $(SUPAPACE_BACKUP),--env SUPAPACE_BACKUP=$(SUPAPACE_BACKUP)) \
	$(if $(SUPAPACE_LAYOUT),--env SUPAPACE_LAYOUT=$(SUPAPACE_LAYOUT))
# SUPAPACE_WIPE_NODE=1 lets the wiped-node drill run (alone and last, in an invocation of its own);
# SUPAPACE_MEASURE=1 the measurements of the backup repository (TestMeasure_).
wipe_env = $(if $(SUPAPACE_WIPE_NODE),--env SUPAPACE_WIPE_NODE=$(SUPAPACE_WIPE_NODE)) \
	$(if $(SUPAPACE_MEASURE),--env SUPAPACE_MEASURE=$(SUPAPACE_MEASURE))
# A node with a pooler label is told so (SUPAPACE_POOLER=1), and one with the outside client
# (SUPAPACE_OUTSIDE=1), and one started with SVC=1 (SUPAPACE_SVC=1): a test that needs any
# of them then fails instead of skipping.
pool_env = $$(docker exec $(NODE) grep -qs '"pooler_label"' /etc/supapace/node.json && echo --env SUPAPACE_POOLER=1) \
	$$(docker exec $(NODE) test -e /var/lib/sp/outside && echo --env SUPAPACE_OUTSIDE=1) \
	$$(docker exec $(NODE) test -e /var/lib/sp/svc && echo --env SUPAPACE_SVC=1)
reach: build
	$(call node_reach,$(REACH_ARGS),$$(docker container inspect $(NODE)-s3 >/dev/null 2>&1 && echo --env SUPAPACE_STANDIN=1) $(backup_env) $(wipe_env) $(pool_env))

# The suite built with the tags reach and dash (dash.test: every test of reach.test
# and the dashboard's), on a node started with DASH=1, bracketed as make reach is.
# The recorded session (studio/session.tsv) goes beside it, where TestDashSession_Replay reads it,
# and the route table (studio/routes.tsv), which the ref, route and secret tests sweep.
# The browser harness's image is loaded into the node first when its archive exists.
reach-dash: build
	CGO_ENABLED=0 $(GO) test -c -tags 'reach dash' -o $(BIN)/dash.test ./test/reach
	cp studio/session.tsv $(BIN)/session.tsv
	cp studio/routes.tsv $(BIN)/routes.tsv
	@if [ -f "$(BROWSERS_TAR)" ]; then $(load_browsers); fi
	$(call node_reach,$(REACH_ARGS),$$(docker container inspect $(NODE)-s3 >/dev/null 2>&1 && echo --env SUPAPACE_STANDIN=1) $(backup_env) $(wipe_env) $(pool_env) $(if $(DASH_FLOW),--env SUPAPACE_DASH_FLOW=$(DASH_FLOW)),dash.test)

# A package's node tests (TestNode_…, or RUN=<pattern>), built with the reach tag, in a
# node started bare, with the archives of $(IMAGE_CACHE)/dash loaded into it; CL_SUPAPACED
# names the installed daemon (the node tests that make a cluster mount it into task containers).
node-proof: build
	@[ -n "$(PKG)" ] || { echo "usage: make node-proof PKG=<directory> [RUN=<pattern>]" >&2; exit 2; }
	@# One line under the lock: the build, the archives a dashboard node loads (so that a
	@# proof of the proxy has its image; a Studio variant, supapace-studio-NAME.tar, is
	@# never loaded by itself), the install and the run.
	$(node_lock) CGO_ENABLED=0 $(GO) test -c -tags reach -o $(BIN)/proof.test ./$(PKG) || exit 1; \
	for f in "$(IMAGE_CACHE)"/dash/*.tar; do case $$f in */supapace-studio-*.tar) continue ;; esac; \
		[ ! -e "$$f" ] || { $(call load_tar,$$f); } || exit 1; done; \
	docker exec $(NODE) /usr/local/bin/node-init.sh install-bins || exit 1; \
	docker exec -e CL_SUPAPACED=$(NODE_BIN)/supapaced $(NODE) $(NODE_BIN)/proof.test -test.v -test.timeout 60m -test.run '$(or $(RUN),^TestNode_)'

# The browser harness's own tests (test/browser), in a node started bare with
# NODE_MEM=6 or more (a browser container may take 4 GiB; CI gives 8), with the harness's image loaded
# into it (make browsers).
browser-test: build
	CGO_ENABLED=0 $(GO) test -c -tags browser -o $(BIN)/browser.test ./test/browser
	@$(load_browsers)
	docker exec $(NODE) /usr/local/bin/node-init.sh install-bins
	docker exec $(NODE) $(NODE_BIN)/browser.test -test.v -test.timeout 60m $(if $(RUN),-test.run '$(RUN)')

reach-reboot: build
	$(node_lock) docker restart -t 60 $(NODE) || exit 1; \
	up=; for i in $$(seq 180); do docker exec $(NODE) test -S /run/supapace/admin.sock && { up=1; break; }; sleep 1; done; \
	[ -n "$$up" ] || { echo "node: admin socket did not appear" >&2; exit 1; }; \
	$(call node_reach_run,-test.run 'TestReach05_AfterReboot|TestReach03' $(REACH_ARGS),-e SUPAPACE_REBOOT=1 $(backup_env))

# On a host prepared by scripts/install-node.sh, as root. The suite runs the
# binaries from $(NODE_BIN), as in the test node, so they are installed there first.
reach-host: build
	install -d -m 0755 $(NODE_BIN) && install -m 0755 $(BIN)/* $(NODE_BIN)/ || exit 1; \
	sh -c '$(call reset,supapaced)' || exit 1; \
	SUPAPACE_HOST=1 $(BIN)/reach.test $(REACH_FLAGS) $(REACH_ARGS); s=$$?; \
	sh -c '$(call reset,supapaced)' || exit 1; exit $$s

# Ctrl-C ends docker exec (with status 0) but reaches no process inside the node: a
# script still running afterwards (its pid file exists) is stopped.
measure:
	docker exec -i $(foreach v,REF IDLE LOAD CLIENTS,$(if $($(v)),-e $(v)=$($(v)))) $(NODE) sh -s < test/measure/cluster_mem.sh; s=$$?; \
	docker exec $(NODE) sh -c 'test ! -e /run/sp-measure.pid || kill $$(cat /run/sp-measure.pid)'; exit $$s

measure-svc:
	docker exec -i $(foreach v,N WARM HOLD KEEP,$(if $($(v)),-e $(v)=$($(v)))) $(NODE) sh -s < test/measure/svc_mem.sh; s=$$?; \
	docker exec $(NODE) sh -c 'test ! -e /run/sp-measure.pid || kill $$(cat /run/sp-measure.pid)'; exit $$s

public-check:
	scripts/check-public.sh --tree

# Checks of the harness itself against the running node $(NODE) (test/harness/harness-test.sh).
harness-test: build
	docker exec $(NODE) /usr/local/bin/node-init.sh install-bins
	NODE=$(NODE) NODE_IMAGE=$(NODE_IMAGE) IMAGE_CACHE="$(IMAGE_CACHE)" BIN=$(BIN) LOCK=$(LOCK) FLEET_S3=$(FLEET_S3) test/harness/harness-test.sh

# The lab slot and the addresses derived from it, one KEY=value per line (for the harness).
lab:
	@printf '%s\n' $(S3_LAB)
