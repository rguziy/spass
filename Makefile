BINARY_NAME = spass
BUILD_DIR = ./build

# Check if the OS is Windows
ifeq ($(OS),Windows_NT)
    MAIL_CLIENT_BINARY_NAME := $(BUILD_DIR)/$(BINARY_NAME).exe
else
    MAIL_CLIENT_BINARY_NAME := $(BUILD_DIR)/$(BINARY_NAME)
endif

build: clean
	@mkdir -p $(BUILD_DIR)
	go build -o $(BINARY_NAME) ./cmd/spass.go

run: build
	$(BINARY_NAME)

clean:
	rm -rf $(BUILD_DIR)

.PHONY: build run clean
