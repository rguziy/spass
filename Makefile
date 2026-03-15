# Go parameters
GO        := go
GOOS      ?= $(shell go env GOOS)
GOARCH    ?= $(shell go env GOARCH)

# Output directory
BUILD_DIR := build

# Find all subdirectories in cmd/
CMDS := $(notdir $(wildcard cmd/*))

# Executable extension
ifeq ($(GOOS),windows)
    EXT := .exe
    MKDIR := if not exist "$(BUILD_DIR)" mkdir "$(BUILD_DIR)"
    RM    := if exist "$(BUILD_DIR)" rmdir /S /Q "$(BUILD_DIR)"
    ECHO  := @echo
else
    EXT :=
    MKDIR := mkdir -p $(BUILD_DIR)
    RM    := rm -rf $(BUILD_DIR)
    ECHO  := @echo
endif

# Default target
all: clean $(CMDS)

# Pattern rule to build each command
$(CMDS):
	$(ECHO) Building $@...
	$(MKDIR)
	$(GO) build -o $(BUILD_DIR)/$@$(EXT) ./cmd/$@

# Clean up binaries
clean:
	$(ECHO) Cleaning build directory...
	$(RM)

# Show available commands
list:
	$(ECHO) Available commands:
	@for cmd in $(CMDS); do echo " - $$cmd"; done

.PHONY: all clean list $(CMDS)

