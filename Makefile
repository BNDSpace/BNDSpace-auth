COMPOSE = docker compose --env-file .secrets/compose.env -f compose.yaml
TEST_COMPOSE = $(COMPOSE) -p bndspace-auth-test -f deploy/test.yaml
ifeq ($(LOCAL_DEPS),1)
COMPOSE += -f deploy/offline.yaml
DEPS = offline-deps
endif
.PHONY: setup up test down test-down offline-deps bootstrap-dev grant-dev revoke-dev invite-dev
setup:
	sh deploy/dev.sh
offline-deps:
	go mod vendor -o "$${VENDOR_DIR:-../.scratch/auth-deps}"
up: setup $(DEPS)
	$(COMPOSE) build auth
	$(COMPOSE) up --no-build -d
test: setup $(DEPS)
	$(TEST_COMPOSE) build auth test
	$(TEST_COMPOSE) up --no-build -d auth
	$(TEST_COMPOSE) run --rm --no-deps test
down:
	$(COMPOSE) down
test-down:
	$(TEST_COMPOSE) down
bootstrap-dev grant-dev revoke-dev invite-dev:
	$(COMPOSE) exec auth /bndspace-auth $@
