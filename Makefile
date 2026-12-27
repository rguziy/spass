BINARY_NAME := spass
VERSION     := 1.1.0
BUILD_DIR   := build
CMD_PATH    := ./cmd

PLATFORMS := \
	linux/amd64 \
	linux/arm/5 \
	linux/arm/6 \
	linux/arm/7 \
	windows/amd64

ifeq ($(OS),Windows_NT)
    RM    := if exist "$(BUILD_DIR)" rmdir /S /Q "$(BUILD_DIR)"
    MKDIR := if not exist "$(BUILD_DIR)" mkdir "$(BUILD_DIR)"
    ZIP   := powershell Compress-Archive -Path
else
    RM    := rm -rf $(BUILD_DIR)
    MKDIR := mkdir -p $(BUILD_DIR)
    ZIP   := zip -j
endif

.PHONY: all clean release help test

all: clean release

release: $(PLATFORMS)

$(PLATFORMS):
	$(eval OS := $(word 1,$(subst /, ,$@)))
	$(eval ARCH := $(word 2,$(subst /, ,$@)))
	$(eval ARM := $(word 3,$(subst /, ,$@)))
	
	@echo "🚀 Building for $(OS)/$(ARCH) $(if $(ARM),v$(ARM))..."
	$(MKDIR)

	$(eval EXT := $(if $(filter windows,$(OS)),.exe,))
	$(eval RELEASE_NAME := $(BINARY_NAME)-$(VERSION)-$(OS)-$(ARCH)$(if $(ARM),v$(ARM),))
	
	GOOS=$(OS) GOARCH=$(ARCH) $(if $(ARM),GOARM=$(ARM),) \
	go build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)$(EXT) $(CMD_PATH)
	
	@if [ "$(OS)" != "Windows_NT" ]; then \
		$(ZIP) $(BUILD_DIR)/$(RELEASE_NAME).zip $(BUILD_DIR)/$(BINARY_NAME)$(EXT); \
		rm $(BUILD_DIR)/$(BINARY_NAME)$(EXT); \
	fi

clean:
	@echo "Cleaning build directory..."
	$(RM)

test:
	go test ./...

help:
	@echo "Available targets:"
	@echo "  make release - Build and zip for all platforms"
	@echo "  make clean   - Remove build directory"
