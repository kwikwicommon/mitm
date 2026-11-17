IOS_OUT ?= ../ios
ANDROID_OUT ?= ../android/src/main/jniLibs
ANDROID_SDK_ROOT ?= $(if $(ANDROIDSDKROOT),$(ANDROIDSDKROOT),$(HOME)/Library/Android/sdk)
ANDROID_NDK_VERSION ?= 28.0.13004108
ANDROID_NDK_HOST_TAG ?= darwin-x86_64
NDK_BIN ?= $(ANDROID_SDK_ROOT)/ndk/$(ANDROID_NDK_VERSION)/toolchains/llvm/prebuilt/$(ANDROID_NDK_HOST_TAG)/bin

BUILD_LIB_NAME ?= libproxy
BUILD_LIB_NAME_XC ?= libproxy
GO_BUILD_FLAGS ?= -ldflags '-w' -trimpath -v

ios-framework:
	mkdir -p $(IOS_OUT)
	CGO_LDFLAGS_ALLOW='-fembed-bitcode' \
	gomobile bind -v -ldflags '-s -w' -trimpath -target=ios -o=$(IOS_OUT)/$(BUILD_LIB_NAME_XC).xcframework ./export/gomobile

TEMP_OUT=./build/ios/temp

ios-arm64:
	$(eval GOARCH=arm64)
	$(eval SDK=iphoneos)
	$(eval SDK_PATH=$(shell xcrun --sdk $(SDK) --show-sdk-path))
	$(eval CLANG=$(shell xcrun --sdk $(SDK) --find clang))
	mkdir -p $(TEMP_OUT)/arm64
	CGO_ENABLED=1 \
	GOOS=ios \
	GOARCH=$(GOARCH) \
	CC="$(CLANG) -target arm64-apple-ios -isysroot $(SDK_PATH) " \
	go build -buildmode=c-archive -tags ios $(GO_BUILD_FLAGS) -o $(TEMP_OUT)/arm64/$(BUILD_LIB_NAME).a .

ios-amd64-simulator:
	$(eval GOARCH=amd64)
	$(eval SDK=iphonesimulator)
	$(eval SDK_PATH=$(shell xcrun --sdk $(SDK) --show-sdk-path))
	$(eval CLANG=$(shell xcrun --sdk $(SDK) --find clang))
	mkdir -p $(TEMP_OUT)/amd64-simulator
	CGO_ENABLED=1 \
	GOOS=ios \
	GOARCH=$(GOARCH) \
	CC="$(CLANG) -target x86_64-apple-ios-simulator -isysroot $(SDK_PATH) " \
	go build -buildmode=c-archive -tags ios $(GO_BUILD_FLAGS) -o $(TEMP_OUT)/amd64-simulator/$(BUILD_LIB_NAME).a .

ios-arm64-simulator:
	$(eval GOARCH=arm64)
	$(eval SDK=iphonesimulator)
	$(eval SDK_PATH=$(shell xcrun --sdk $(SDK) --show-sdk-path))
	$(eval CLANG=$(shell xcrun --sdk $(SDK) --find clang))
	mkdir -p $(TEMP_OUT)/arm64-simulator
	CGO_ENABLED=1 \
	GOOS=ios \
	GOARCH=$(GOARCH) \
	CC="$(CLANG) -target arm64-apple-ios-simulator -isysroot $(SDK_PATH) " \
	go build -buildmode=c-archive -tags ios $(GO_BUILD_FLAGS) -o $(TEMP_OUT)/arm64-simulator/$(BUILD_LIB_NAME).a .

ios-xcframework: ios-arm64 ios-amd64-simulator ios-arm64-simulator
	lipo \
	-create \
	$(TEMP_OUT)/amd64-simulator/$(BUILD_LIB_NAME).a \
	$(TEMP_OUT)/arm64-simulator/$(BUILD_LIB_NAME).a \
	-output $(TEMP_OUT)/iphonesimulator.a
	mkdir -p $(TEMP_OUT)/ios-arm64
	mkdir -p $(TEMP_OUT)/ios-simulator
	mkdir -p $(IOS_OUT)
	mv $(TEMP_OUT)/arm64/$(BUILD_LIB_NAME).a $(TEMP_OUT)/ios-arm64/$(BUILD_LIB_NAME).a
	cp $(TEMP_OUT)/arm64/$(BUILD_LIB_NAME).h $(TEMP_OUT)/ios-arm64/$(BUILD_LIB_NAME).h
	mv $(TEMP_OUT)/iphonesimulator.a $(TEMP_OUT)/ios-simulator/$(BUILD_LIB_NAME).a
	mv $(TEMP_OUT)/arm64-simulator/$(BUILD_LIB_NAME).h $(TEMP_OUT)/ios-simulator/$(BUILD_LIB_NAME).h
	lipo -info $(TEMP_OUT)/ios-arm64/$(BUILD_LIB_NAME).a
	lipo -info $(TEMP_OUT)/ios-simulator/$(BUILD_LIB_NAME).a
	xcodebuild -create-xcframework \
		-output $(TEMP_OUT)/$(BUILD_LIB_NAME).xcframework \
		-library $(TEMP_OUT)/ios-arm64/$(BUILD_LIB_NAME).a \
		-headers $(TEMP_OUT)/ios-arm64/$(BUILD_LIB_NAME).h \
		-library $(TEMP_OUT)/ios-simulator/$(BUILD_LIB_NAME).a \
		-headers $(TEMP_OUT)/ios-simulator/$(BUILD_LIB_NAME).h
	rm -rf $(TEMP_OUT)/ios-arm64
	rm -rf $(TEMP_OUT)/ios-simulator
	rm -rf $(TEMP_OUT)/amd64-simulator
	rm -rf $(TEMP_OUT)/arm64-simulator
	rm -rf $(TEMP_OUT)/arm64
	rm -rf $(IOS_OUT)/$(BUILD_LIB_NAME).xcframework
	mv $(TEMP_OUT)/$(BUILD_LIB_NAME).xcframework $(IOS_OUT)
	rm -rf $(TEMP_OUT)

ios: ios-xcframework

android-aar:
	mkdir -p $(ANDROID_OUT)
	CGO_LDFLAGS_ALLOW='-fembed-bitcode' \
	gomobile bind -v -ldflags '-s -w' -trimpath -target=android -javapkg=com.uoobal -o=$(ANDROID_OUT)/$(BUILD_LIB_NAME).aar ./export/gomobile

android-armv7a:
	mkdir -p $(ANDROID_OUT)/armeabi-v7a
	CGO_ENABLED=1 \
	GOOS=android \
	GOARCH=arm \
	GOARM=7 \
	CC=$(NDK_BIN)/armv7a-linux-androideabi21-clang \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(ANDROID_OUT)/armeabi-v7a/$(BUILD_LIB_NAME).so .

android-arm64:
	mkdir -p $(ANDROID_OUT)/arm64-v8a
	CGO_ENABLED=1 \
	GOOS=android \
	GOARCH=arm64 \
	CC=$(NDK_BIN)/aarch64-linux-android21-clang \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(ANDROID_OUT)/arm64-v8a/$(BUILD_LIB_NAME).so .

android-x86:
	mkdir -p $(ANDROID_OUT)/x86
	CGO_ENABLED=1 \
	GOOS=android \
	GOARCH=386 \
	CC=$(NDK_BIN)/i686-linux-android21-clang \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(ANDROID_OUT)/x86/$(BUILD_LIB_NAME).so .

android-x86_64:
	mkdir -p $(ANDROID_OUT)/x86_64
	CGO_ENABLED=1 \
	GOOS=android \
	GOARCH=amd64 \
	CC=$(NDK_BIN)/x86_64-linux-android21-clang \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(ANDROID_OUT)/x86_64/$(BUILD_LIB_NAME).so .

android: android-armv7a android-arm64 android-x86 android-x86_64

WINDOWS_OUT ?= ../windows/bin

windows-x86:
	mkdir -p $(WINDOWS_OUT)/x86
	CGO_ENABLED=1 \
	GOOS=windows \
	GOARCH=386 \
	CC=i686-w64-mingw32-gcc \
	CXX=i686-w64-mingw32-g++ \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(WINDOWS_OUT)/x86/$(BUILD_LIB_NAME).dll .

windows-x86_64:
	mkdir -p $(WINDOWS_OUT)/x64
	CGO_ENABLED=1 \
	GOOS=windows \
	GOARCH=amd64 \
	CC=x86_64-w64-mingw32-gcc \
	CXX=x86_64-w64-mingw32-g++ \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(WINDOWS_OUT)/x64/$(BUILD_LIB_NAME).dll .

windows-arm64:
	mkdir -p $(WINDOWS_OUT)/arm64
	CGO_ENABLED=1 \
	GOOS=windows \
	GOARCH=arm64 \
	CC=aarch64-w64-mingw32-gcc \
	CXX=aarch64-w64-mingw32-g++ \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(WINDOWS_OUT)/arm64/$(BUILD_LIB_NAME).dll .

windows: windows-x86_64 windows-arm64

LINUX_OUT ?= ../linux

linux-amd64:
	mkdir -p $(LINUX_OUT)
	CGO_ENABLED=1 \
	GOOS=linux \
	GOARCH=amd64 \
	CC=x86_64-linux-gnu-gcc \
	CXX=x86_64-linux-gnu-g++ \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(LINUX_OUT)/$(BUILD_LIB_NAME).so .

linux-arm64:
	mkdir -p $(LINUX_OUT)
	CGO_ENABLED=1 \
	GOOS=linux \
	GOARCH=arm64 \
	CC=aarch64-linux-gnu-gcc \
	CXX=aarch64-linux-gnu-g++ \
	go build -buildmode=c-shared $(GO_BUILD_FLAGS) -o $(LINUX_OUT)/$(BUILD_LIB_NAME).so .

linux: linux-amd64

WEB_OUT ?= ../web

web-wasm:
	mkdir -p $(WEB_OUT)
	GOOS=js \
	GOARCH=wasm \
	go build -ldflags '-w' -trimpath -v -o $(WEB_OUT)/$(BUILD_LIB_NAME).wasm ./export/web
	cp $(shell go env GOROOT)/misc/wasm/wasm_exec.js $(WEB_OUT)/wasm_exec.js

web: web-wasm

cp-dl:
	cp -r $(shell flutter --version --machine | jq -r '.flutterRoot')/bin/cache/dart-sdk/include ./dart_api_dl/

all: cp-dl ios android windows linux web
