package main

/*
#include <stdlib.h>

typedef void (*DartCallback)(long long, char*, char*);
typedef void (*AiEventCallback)(char*);

static void call_dart(long long cb, long long id, char* type, char* json) {
    ((DartCallback)cb)(id, type, json);
}

static void call_ai_event(long long cb, char* json) {
    ((AiEventCallback)cb)(json);
}
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"unsafe"

	airuntime "github.com/kwikwicommon/uni_ai_base/runtime"
)

//export CallbackWrapper
func CallbackWrapper(id C.longlong, typeStr *C.char, dataStr *C.char) {
	// This function is invoked from Go and forwards to the Dart callback pointer.
}

var cCallback = newNativeCallbackState()
var aiCallback = newNativeCallbackState()

type nativeCallbackState struct {
	mu         sync.Mutex
	cond       *sync.Cond
	ptr        int64
	generation uint64
	active     int
}

func newNativeCallbackState() *nativeCallbackState {
	state := &nativeCallbackState{}
	state.cond = sync.NewCond(&state.mu)
	return state
}

func (s *nativeCallbackState) set(ptr int64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ptr = ptr
	s.generation++
	return s.generation
}

func (s *nativeCallbackState) clear() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ptr = 0
	s.generation++
	if s.active == 0 {
		s.cond.Broadcast()
	}
	return s.generation
}

func (s *nativeCallbackState) waitForIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.active > 0 {
		s.cond.Wait()
	}
}

func (s *nativeCallbackState) begin(generation uint64) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ptr == 0 || s.generation != generation {
		return 0, false
	}
	s.active++
	return s.ptr, true
}

func (s *nativeCallbackState) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active > 0 {
		s.active--
	}
	if s.active == 0 {
		s.cond.Broadcast()
	}
}

func goStringFromCString(value *C.char) string {
	if value == nil {
		return ""
	}
	return C.GoString(value)
}

//export GetProxyRuntimeVersion
func GetProxyRuntimeVersion() *C.char {
	return C.CString(runtimeVersion)
}

//export SetCallback
func SetCallback(ptr C.longlong) {
	log.Printf("[PROXY] CGO: setting Dart callback pointer: %d", ptr)
	if ptr == 0 {
		cCallback.clear()
		ClearDartCallback()
		cCallback.waitForIdle()
		return
	}
	generation := cCallback.set(int64(ptr))

	SetDartCallback(func(id int64, msgType string, json string) {
		callbackPtr, ok := cCallback.begin(generation)
		if !ok {
			return
		}
		defer cCallback.end()

		typePtr := C.CString(msgType)
		jsonPtr := C.CString(json)

		// NativeCallable.listener dispatches asynchronously, so Dart owns and frees these C strings.
		C.call_dart(C.longlong(callbackPtr), C.longlong(id), typePtr, jsonPtr)
	})
}

//export ClearCallback
func ClearCallback() {
	log.Printf("[PROXY] CGO: clearing Dart callback pointer")
	cCallback.clear()
	ClearDartCallback()
	cCallback.waitForIdle()
}

//export SetCertificate
func SetCertificate(certPath *C.char, keyPath *C.char) C.int {
	certFile := goStringFromCString(certPath)
	keyFile := goStringFromCString(keyPath)

	log.Printf("[PROXY] CGO: setting CA certificate paths, cert: %s, key: %s", certFile, keyFile)

	// go-mitmproxy loads the CA from the file paths via cert.NewCA.
	if err := SetCACertificatePath(certFile, keyFile); err != nil {
		log.Printf("[PROXY] CGO: failed to set CA certificate paths: %v", err)
		return -1
	}
	return 0
}

//export ResumeRequestC
func ResumeRequestC(id C.longlong, actionJSON *C.char) {
	ResumeRequest(int64(id), goStringFromCString(actionJSON))
}

//export SetRequestInterceptionEnabledC
func SetRequestInterceptionEnabledC(enabled C.int) {
	SetRequestInterceptionEnabled(enabled != 0)
}

//export GetRuntimeManifestJSON
func GetRuntimeManifestJSON() *C.char {
	return C.CString(RuntimeManifestJSON())
}

//export SetProxyListenPolicy
func SetProxyListenPolicy(policyJSON *C.char) C.int {
	if err := setProxyListenPolicy(goStringFromCString(policyJSON)); err != nil {
		log.Printf("[PROXY] CGO: failed to set listen policy: %v", err)
		return -1
	}
	return 0
}

//export StartProxy
func StartProxy(port C.int) C.int {
	log.Printf("[PROXY] CGO: starting proxy server on port %d", int(port))
	if err := StartProxyServer(int(port)); err != nil {
		log.Printf("[PROXY] CGO: failed to start proxy server: %v", err)
		return -1
	}
	log.Printf("[PROXY] CGO: proxy server started successfully")
	return 0
}

//export GetNextRequest
func GetNextRequest() *C.char {
	data := GetNextRequestData()
	if data == nil {
		return nil
	}
	log.Printf("[PROXY] CGO: fetched request data")
	return C.CString(string(data))
}

//export GetNextResponse
func GetNextResponse() *C.char {
	data := GetNextResponseData()
	if data == nil {
		return nil
	}
	log.Printf("[PROXY] CGO: fetched response data")
	return C.CString(string(data))
}

//export FreeCString
func FreeCString(ptr *C.char) {
	if ptr == nil {
		return
	}
	C.free(unsafe.Pointer(ptr))
}

//export ForceSniffAiInitRuntime
func ForceSniffAiInitRuntime(ptr C.longlong) C.int {
	if ptr == 0 {
		return 1
	}
	generation := aiCallback.set(int64(ptr))
	aiService.Init(func(eventJSON string) {
		callbackPtr, ok := aiCallback.begin(generation)
		if !ok {
			return
		}
		defer aiCallback.end()
		C.call_ai_event(C.longlong(callbackPtr), C.CString(eventJSON))
	})
	return 0
}

//export ForceSniffAiStartRun
func ForceSniffAiStartRun(requestJSON *C.char) C.int {
	if requestJSON == nil {
		return 1
	}
	return aiStatus(aiService.StartRun(C.GoString(requestJSON)))
}

//export ForceSniffAiCancelRun
func ForceSniffAiCancelRun(runID *C.char) C.int {
	if runID == nil {
		return 1
	}
	return aiStatus(aiService.CancelRun(C.GoString(runID)))
}

//export ForceSniffAiContinueRun
func ForceSniffAiContinueRun(runID *C.char, decisionJSON *C.char) C.int {
	if runID == nil || decisionJSON == nil {
		return 1
	}
	return aiStatus(aiService.ContinueRun(C.GoString(runID), C.GoString(decisionJSON)))
}

//export ForceSniffAiListModels
func ForceSniffAiListModels(providerJSON *C.char) *C.char {
	if providerJSON == nil {
		return aiResultJSON("", airuntime.NewCodedError(
			airuntime.ErrCodeInvalidRequest,
			"provider config is required",
		))
	}
	payload, err := aiService.ListModels(context.Background(), C.GoString(providerJSON))
	return aiResultJSON(payload, err)
}

//export ForceSniffAiTestProvider
func ForceSniffAiTestProvider(providerJSON *C.char) *C.char {
	if providerJSON == nil {
		return aiResultJSON("", airuntime.NewCodedError(
			airuntime.ErrCodeInvalidRequest,
			"provider config is required",
		))
	}
	payload, err := aiService.TestProvider(context.Background(), C.GoString(providerJSON))
	return aiResultJSON(payload, err)
}

//export ForceSniffAiShutdown
func ForceSniffAiShutdown() C.int {
	aiCallback.clear()
	aiService.Shutdown()
	aiCallback.waitForIdle()
	return 0
}

func aiStatus(err error) C.int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, airuntime.ErrNotInitialized):
		return 2
	case errors.Is(err, airuntime.ErrUnknownRun):
		return 3
	case errors.Is(err, airuntime.ErrNotWaiting):
		return 4
	case errors.Is(err, airuntime.ErrDuplicateRun):
		return 5
	default:
		return 1
	}
}

func aiResultJSON(payload string, err error) *C.char {
	if err == nil {
		return C.CString(`{"ok":true,"data":` + payload + `}`)
	}
	encoded, _ := json.Marshal(map[string]any{
		"ok":        false,
		"errorCode": airuntime.ClassifyError(context.Background(), err),
		"message":   err.Error(),
	})
	return C.CString(string(encoded))
}

//export StopProxy
func StopProxy() {
	log.Printf("[PROXY] CGO: stopping proxy server")
	StopProxyServer()
	log.Printf("[PROXY] CGO: proxy server stopped")
}

//export SetSSLBypassList
func SetSSLBypassList(domainsJSON *C.char) C.int {
	json := goStringFromCString(domainsJSON)
	log.Printf("[PROXY] CGO: setting SSL bypass list: %s", json)
	if err := SetSSLBypass(json); err != nil {
		log.Printf("[PROXY] CGO: failed to set SSL bypass list: %v", err)
		return -1
	}
	return 0
}

//export SetUpstreamProxyURL
func SetUpstreamProxyURL(proxyURL *C.char) {
	url := goStringFromCString(proxyURL)
	log.Printf("[PROXY] CGO: setting upstream proxy: %s", url)
	SetUpstreamProxy(url)
}

//export SetUpstreamProxyBypassList
func SetUpstreamProxyBypassList(listJSON *C.char) C.int {
	payload := goStringFromCString(listJSON)
	log.Printf("[PROXY] CGO: setting upstream proxy bypass list: %s", payload)
	if err := SetUpstreamProxyBypass(payload); err != nil {
		log.Printf("[PROXY] CGO: failed to set upstream proxy bypass list: %v", err)
		return -1
	}
	return 0
}

//export SetWebSocketFrameRulesJSON
func SetWebSocketFrameRulesJSON(rulesJSON *C.char) C.int {
	rules := goStringFromCString(rulesJSON)
	log.Printf("[PROXY] CGO: setting WebSocket frame rules")
	if err := SetWebSocketFrameRules(rules); err != nil {
		log.Printf("[PROXY] CGO: failed to set WebSocket frame rules: %v", err)
		return -1
	}
	return 0
}

//export SetSSERewriteRulesJSON
func SetSSERewriteRulesJSON(rulesJSON *C.char) C.int {
	rules := goStringFromCString(rulesJSON)
	log.Printf("[PROXY] CGO: setting SSE rewrite rules")
	if err := SetSSERewriteRules(rules); err != nil {
		log.Printf("[PROXY] CGO: failed to set SSE rewrite rules: %v", err)
		return -1
	}
	return 0
}

//export SendWebSocketMessageC
func SendWebSocketMessageC(requestID C.longlong, direction *C.char, opcode C.int, payloadBase64 *C.char) C.int {
	if SendWebSocketMessage(
		int64(requestID),
		goStringFromCString(direction),
		int(opcode),
		goStringFromCString(payloadBase64),
	) {
		return 1
	}
	return 0
}

//export SetThrottleConfigJSON
func SetThrottleConfigJSON(configJSON *C.char) C.int {
	config := goStringFromCString(configJSON)
	log.Printf("[PROXY] CGO: setting throttle configuration")
	if err := SetThrottleConfig(config); err != nil {
		log.Printf("[PROXY] CGO: failed to set throttle configuration: %v", err)
		return -1
	}
	return 0
}

//export SetDNSOverridesJSON
func SetDNSOverridesJSON(overridesJSON *C.char) C.int {
	overrides := goStringFromCString(overridesJSON)
	log.Printf("[PROXY] CGO: setting DNS overrides")
	if err := SetDNSOverrides(overrides); err != nil {
		log.Printf("[PROXY] CGO: failed to set DNS overrides: %v", err)
		return -1
	}
	return 0
}

//export SetReverseProxyRulesJSON
func SetReverseProxyRulesJSON(rulesJSON *C.char) C.int {
	rules := goStringFromCString(rulesJSON)
	log.Printf("[PROXY] CGO: setting reverse proxy rules")
	if err := SetReverseProxyRules(rules); err != nil {
		log.Printf("[PROXY] CGO: failed to set reverse proxy rules: %v", err)
		return -1
	}
	return 0
}

//export SetPortForwardRulesJSON
func SetPortForwardRulesJSON(rulesJSON *C.char) C.int {
	rules := goStringFromCString(rulesJSON)
	log.Printf("[PROXY] CGO: setting port forward rules")
	if err := SetPortForwardRules(rules); err != nil {
		log.Printf("[PROXY] CGO: failed to set port forward rules: %v", err)
		return -1
	}
	return 0
}

//export SetClientCertificateRulesJSON
func SetClientCertificateRulesJSON(rulesJSON *C.char) C.int {
	rules := goStringFromCString(rulesJSON)
	log.Printf("[PROXY] CGO: setting client certificate rules")
	if err := SetClientCertificateRules(rules); err != nil {
		log.Printf("[PROXY] CGO: failed to set client certificate rules: %v", err)
		return -1
	}
	return 0
}

//export SetCaptureModeJSON
func SetCaptureModeJSON(payload *C.char) *C.char {
	status := applyCaptureModeJSON(goStringFromCString(payload))
	return C.CString(status)
}

//export GetCaptureModeStatus
func GetCaptureModeStatus() *C.char {
	return C.CString(currentCaptureModeStatus())
}

//export InspectNetworkRoutingRulesJSON
func InspectNetworkRoutingRulesJSON(rulesJSON *C.char) *C.char {
	return C.CString(InspectNetworkRoutingRules(goStringFromCString(rulesJSON)))
}
