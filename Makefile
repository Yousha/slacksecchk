MAKEFLAGS += --no-print-directory

CC = gcc
CFLAGS ?= -Wall -Wextra -O2 -std=c99
DEBUG_CFLAGS ?= -Wall -Wextra -g -std=c99
CPPFLAGS ?=
LDFLAGS ?=

VERSION_FILE = VERSION.txt
VERSION = $(strip $(shell cat $(VERSION_FILE) 2>/dev/null))
VERSION_VALID = $(shell printf '%s\n' '$(VERSION)' | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$$' && echo yes)
ifneq ($(VERSION_VALID),yes)
$(error VERSION.txt must contain MAJOR.MINOR.PATCH.BUILD, for example 1.1.0.0)
endif
CPPFLAGS += -DSLACKSECCHK_VERSION=\"$(VERSION)\"

ARCH ?= native
ifeq ($(ARCH),x86)
ARCH_FLAGS = -m32
else ifeq ($(ARCH),x64)
ARCH_FLAGS = -m64
else ifeq ($(ARCH),native)
ARCH_FLAGS =
else
$(error Unsupported ARCH '$(ARCH)'; use native, x86, or x64)
endif

TARGET = artifacts/slacksecchk
OBJS = artifacts/slacksecchk.o artifacts/rules.o artifacts/audit_utils.o \
       artifacts/rules_packages.o artifacts/rules_services.o artifacts/rules_boot.o \
       artifacts/rules_kernel.o artifacts/rules_accounts.o artifacts/rules_filesystem.o \
       artifacts/rules_network.o artifacts/rules_logging.o artifacts/rules_misc.o artifacts/rules_security.o artifacts/security_checks.o \
       artifacts/system_inventory.o artifacts/cli_output.o
UNIT_TEST = artifacts/test_audit_utils
CLI_TEST = artifacts/test_cli_output
INVENTORY_TEST = artifacts/test_system_inventory
SECURITY_TEST = artifacts/test_security_checks

all: $(TARGET)

$(TARGET): $(OBJS) $(VERSION_FILE)
	@echo "Linking executable..."
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -o $@ $(OBJS) $(LDFLAGS) $(ARCH_FLAGS)

artifacts/%.o: src/%.c $(VERSION_FILE)
	@mkdir -p artifacts
	@echo "Compiling $<..."
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -MMD -MP -MF $(@:.o=.d) -c $< -o $@

$(INVENTORY_TEST): tests/test_system_inventory.c src/system_inventory.c src/system_inventory.h $(VERSION_FILE)
	@mkdir -p artifacts
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -Isrc tests/test_system_inventory.c src/system_inventory.c -o $@ $(LDFLAGS) $(ARCH_FLAGS)

$(SECURITY_TEST): tests/test_security_checks.c src/security_checks.c src/security_checks.h src/security_audits.h src/rules_security.c src/rules.h src/audit_utils.c src/audit_utils.h src/system_inventory.c src/system_inventory.h $(VERSION_FILE)
	@mkdir -p artifacts
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -Isrc tests/test_security_checks.c src/security_checks.c src/rules_security.c src/audit_utils.c src/system_inventory.c -o $@ $(LDFLAGS) $(ARCH_FLAGS)

$(UNIT_TEST): tests/test_audit_utils.c src/audit_utils.c src/audit_utils.h src/system_inventory.c src/system_inventory.h $(VERSION_FILE)
	@mkdir -p artifacts
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -Isrc tests/test_audit_utils.c src/audit_utils.c src/system_inventory.c -o $@ $(LDFLAGS) $(ARCH_FLAGS)

$(CLI_TEST): tests/test_cli_output.c src/cli_output.c src/cli_output.h src/audit_utils.c src/audit_utils.h src/system_inventory.c src/system_inventory.h $(VERSION_FILE)
	@mkdir -p artifacts
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) -Isrc tests/test_cli_output.c src/cli_output.c src/audit_utils.c src/system_inventory.c -o $@ $(LDFLAGS) $(ARCH_FLAGS)

debug:
	$(MAKE) clean
	$(MAKE) CFLAGS="$(DEBUG_CFLAGS)" all

clean:
	@echo "Cleaning..."
	rm -rf artifacts
	rm -f ./test_output.txt

test: $(TARGET) $(UNIT_TEST) $(INVENTORY_TEST) $(SECURITY_TEST) $(CLI_TEST)
	@echo "Running unit tests..."
	./$(UNIT_TEST)
	@echo "Running inventory tests..."
	./$(INVENTORY_TEST)
	@echo "Running security-check tests..."
	./$(SECURITY_TEST)
	@echo "Running CLI output tests..."
	./$(CLI_TEST)
	@echo "Running smoke tests..."
	bash ./test.sh

# Optional memory/undefined-behavior validation for the full test suite.
test-sanitize:
	$(MAKE) clean
	$(MAKE) CFLAGS="-Wall -Wextra -O1 -g -std=c99 -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="$(LDFLAGS) -fsanitize=address,undefined" test

install: $(TARGET)
	@echo "Installing binary..."
	install -D -m 0755 $(TARGET) /usr/local/bin/slacksecchk

uninstall:
	@echo "Uninstalling binary..."
	rm -f /usr/local/bin/slacksecchk

checksums:
	find . \
		\( -type d \
			\( -name .git -o -name .idea -o -name .vscode -o -name .vs \
			   -o -name artifacts -o -name node_modules -o -name coverage \
			   -o -name .cache -o -name vendor -o -name __pycache__ \
			   -o -name bootstrap -o -name cache -o -name packages \
			   -o -name lua_modules \
			\) -prune \
		\) -o \
		\( -type f -not -name '.DS_Store' -not -name 'Thumbs.db' \
		   -not -name 'Checksums.sha256' -print0 \
		\) | sort -z | xargs -0 sha256sum > Checksums.sha256
usage:
	@echo "Usage: make [ARCH=native|x86|x64] [all | clean | test | test-sanitize | checksums | install | uninstall | debug]"

# Compiler-generated dependencies keep incremental builds correct without
# forcing every source file to rebuild when an unrelated header changes.
-include $(OBJS:.o=.d)

.PHONY: all clean test test-sanitize checksums install uninstall debug usage
