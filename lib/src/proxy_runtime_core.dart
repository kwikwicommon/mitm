import 'dart:async';
import 'dart:convert';
import 'dart:ffi';

import 'package:debug_logger/debug_logger.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart';
import 'package:meta/meta.dart';

import 'proxy_bindings.dart';
import 'runtime_library_resolver.dart';
import 'runtime_models.dart';
import 'routing_inspection.g.dart';

typedef _NativeProxyCallback =
    NativeCallable<Void Function(Int64, Pointer<Utf8>, Pointer<Utf8>)>;

class ProxyRuntimeCore {
  static const Duration _retiredCallbackCloseDelay = Duration(seconds: 10);

  final ProxyRuntimeLibraryResolver _libraryResolver;

  ProxyBindings? _bindingsInstance;
  DynamicLibrary? _libraryInstance;
  ProxyPluginAvailability? _availabilityInstance;
  _NativeProxyCallback? _keepAliveCallback;
  final List<_NativeProxyCallback> _retiredCallbacks = <_NativeProxyCallback>[];
  Timer? _retiredCallbackCleanupTimer;

  ProxyRuntimeCore({
    ProxyRuntimeLibraryResolver libraryResolver =
        const ProxyRuntimeLibraryResolver(),
  }) : _libraryResolver = libraryResolver;

  ProxyPluginAvailability get availability {
    _availabilityInstance ??= _detectAvailability();
    return _availabilityInstance!;
  }

  bool get isSupported => availability.isAvailable;
  ProxyRuntimeNativeManifest? get nativeManifest => availability.nativeManifest;
  DynamicLibrary get runtimeLibrary => _loadLibrary();

  ProxyPluginAvailability refreshAvailability() {
    if (_keepAliveCallback != null || _retiredCallbacks.isNotEmpty) {
      return availability;
    }
    _bindingsInstance = null;
    _libraryInstance = null;
    _availabilityInstance = null;
    return availability;
  }

  Future<void> startProxy(int port) async {
    _validatePort(port);
    try {
      logger.d('Starting proxy server on port: $port');
      final result = _bindings.StartProxy(port);
      if (result != 0) {
        logger.w('Failed to start proxy server, error code: $result');
        throw Exception('Failed to start proxy server, error code: $result');
      }
      logger.d('Proxy server started successfully');
    } catch (e) {
      logger.w('Error while starting proxy server: $e');
      rethrow;
    }
  }

  Future<void> setCertificate(String certPath, String keyPath) async {
    final certPtr = certPath.toNativeUtf8();
    final keyPtr = keyPath.toNativeUtf8();

    try {
      final result = _bindings.SetCertificate(certPtr.cast(), keyPtr.cast());
      ensureNativeCallSucceeded(result, 'set certificate');
    } finally {
      malloc.free(certPtr);
      malloc.free(keyPtr);
    }
  }

  void registerCallback(
    void Function(int id, String type, String json) callback,
  ) {
    clearCallback();
    final nativeCallback =
        NativeCallable<
          Void Function(Int64, Pointer<Utf8>, Pointer<Utf8>)
        >.listener((int id, Pointer<Utf8> typePtr, Pointer<Utf8> jsonPtr) {
          var type = '';
          var json = '';
          try {
            type = typePtr == nullptr ? '' : typePtr.toDartString();
            json = jsonPtr == nullptr ? '' : jsonPtr.toDartString();
            callback(id, type, json);
          } catch (error, stackTrace) {
            logger.w('Native proxy callback failed: $error\n$stackTrace');
          } finally {
            _freeNativeCallbackString(typePtr);
            _freeNativeCallbackString(jsonPtr);
          }
        });

    try {
      _bindings.SetCallback(nativeCallback.nativeFunction.address);
      _keepAliveCallback = nativeCallback;
    } catch (_) {
      nativeCallback.close();
      rethrow;
    }
  }

  void clearCallback() {
    final callback = _keepAliveCallback;
    if (callback == null) {
      return;
    }

    _bindings.ClearCallback();
    _keepAliveCallback = null;
    _retireCallback(callback);
  }

  void _retireCallback(_NativeProxyCallback callback) {
    // NativeCallable.listener delivery is asynchronous, so queued callbacks
    // need a short grace period to decode and release native strings.
    _retiredCallbacks.add(callback);
    _retiredCallbackCleanupTimer ??= Timer(
      _retiredCallbackCloseDelay,
      _closeRetiredCallbacks,
    );
  }

  void _closeRetiredCallbacks() {
    final callbacks = List<_NativeProxyCallback>.of(_retiredCallbacks);
    _retiredCallbacks.clear();
    _retiredCallbackCleanupTimer = null;

    for (final callback in callbacks) {
      callback.close();
    }
  }

  void _freeNativeCallbackString(Pointer<Utf8> pointer) {
    if (pointer == nullptr) {
      return;
    }

    try {
      _bindings.FreeCString(pointer.cast());
    } catch (error, stackTrace) {
      logger.w(
        'Native proxy callback string cleanup failed: $error\n$stackTrace',
      );
    }
  }

  void resumeRequest(int id, String actionJson) {
    final jsonPtr = actionJson.toNativeUtf8();
    try {
      _bindings.ResumeRequestC(id, jsonPtr.cast());
    } finally {
      malloc.free(jsonPtr);
    }
  }

  void setRequestInterceptionEnabled(bool enabled) {
    _bindings.SetRequestInterceptionEnabledC(enabled ? 1 : 0);
  }

  Future<void> stopProxy() async {
    _bindings.StopProxy();
  }

  RequestData? getNextRequest() {
    final ptr = _bindings.GetNextRequest();
    if (ptr == nullptr) {
      return null;
    }
    try {
      final jsonStr = ptr.cast<Utf8>().toDartString();
      final data = decodeProxyJson(jsonStr);
      return RequestData.fromJson(data);
    } finally {
      _bindings.FreeCString(ptr);
    }
  }

  ResponseData? getNextResponse() {
    final ptr = _bindings.GetNextResponse();
    if (ptr == nullptr) {
      return null;
    }
    try {
      final jsonStr = ptr.cast<Utf8>().toDartString();
      final data = decodeProxyJson(jsonStr);
      return ResponseData.fromJson(data);
    } finally {
      _bindings.FreeCString(ptr);
    }
  }

  Future<void> setSSLBypassList(List<String> domains) async {
    final jsonStr = jsonEncode(domains);
    final jsonPtr = jsonStr.toNativeUtf8();

    try {
      final result = _bindings.SetSSLBypassList(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set SSL bypass list');
    } finally {
      malloc.free(jsonPtr);
    }
  }

  void setUpstreamProxy(String proxyURL) {
    final urlPtr = proxyURL.toNativeUtf8();
    try {
      _bindings.SetUpstreamProxyURL(urlPtr.cast());
    } finally {
      malloc.free(urlPtr);
    }
  }

  Future<void> setUpstreamProxyBypassList(List<String> patterns) async {
    final jsonStr = jsonEncode(patterns);
    final jsonPtr = jsonStr.toNativeUtf8();
    try {
      final result = _bindings.SetUpstreamProxyBypassList(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set upstream proxy bypass list');
    } on ArgumentError catch (error) {
      // Prebuilt libraries that predate this export still load. The setter
      // stays lazy so a missing symbol does not take down the runtime.
      logger.w(
        'SetUpstreamProxyBypassList is unavailable in this native runtime: $error',
      );
    } finally {
      malloc.free(jsonPtr);
    }
  }

  Future<void> setWebSocketFrameRules(List<Map<String, dynamic>> rules) async {
    await _setJsonRules(
      rules,
      _bindings.SetWebSocketFrameRulesJSON,
      'WebSocket frame rules',
    );
  }

  Future<void> setSseRewriteRules(List<Map<String, dynamic>> rules) async {
    await _setJsonRules(
      rules,
      _bindings.SetSSERewriteRulesJSON,
      'SSE rewrite rules',
    );
  }

  Future<bool> sendWebSocketMessage(
    int requestId,
    String direction,
    int opcode,
    String payloadBase64,
  ) async {
    final directionPtr = direction.toNativeUtf8();
    final payloadPtr = payloadBase64.toNativeUtf8();
    try {
      final result = _bindings.SendWebSocketMessageC(
        requestId,
        directionPtr.cast(),
        opcode,
        payloadPtr.cast(),
      );
      return result != 0;
    } finally {
      malloc.free(directionPtr);
      malloc.free(payloadPtr);
    }
  }

  Future<void> setListenPolicy(Map<String, dynamic> policy) async {
    final jsonStr = jsonEncode(policy);
    final jsonPtr = jsonStr.toNativeUtf8();
    try {
      final result = _bindings.SetProxyListenPolicy(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set proxy listen policy');
    } finally {
      malloc.free(jsonPtr);
    }
  }

  Future<void> setThrottleConfig(Map<String, dynamic>? config) async {
    final jsonStr = jsonEncode(config ?? const <String, dynamic>{});
    final jsonPtr = jsonStr.toNativeUtf8();
    try {
      final result = _bindings.SetThrottleConfigJSON(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set throttle config');
    } finally {
      malloc.free(jsonPtr);
    }
  }

  Future<void> setDnsOverrides(Map<String, String> overrides) async {
    final jsonStr = jsonEncode(overrides);
    final jsonPtr = jsonStr.toNativeUtf8();
    try {
      final result = _bindings.SetDNSOverridesJSON(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set DNS overrides');
    } finally {
      malloc.free(jsonPtr);
    }
  }

  Map<String, dynamic>? inspectNetworkRoutingRules(Map<String, dynamic> rules) {
    if (!isSupported) return null;
    final bindings = RoutingInspectionBindings(runtimeLibrary);
    final input = jsonEncode(rules).toNativeUtf8();
    try {
      final output = bindings.InspectNetworkRoutingRulesJSON(input.cast());
      if (output == nullptr)
        throw StateError('Native routing inspection returned no result.');
      try {
        return Map<String, dynamic>.from(
          jsonDecode(output.cast<Utf8>().toDartString()) as Map,
        );
      } finally {
        bindings.FreeCString(output);
      }
    } finally {
      calloc.free(input);
    }
  }

  Future<void> setReverseProxyRules(List<Map<String, dynamic>> rules) async {
    await _setJsonRules(
      rules,
      _bindings.SetReverseProxyRulesJSON,
      'reverse proxy rules',
    );
  }

  Future<void> setPortForwardRules(List<Map<String, dynamic>> rules) async {
    await _setJsonRules(
      rules,
      _bindings.SetPortForwardRulesJSON,
      'port forward rules',
    );
  }

  Future<void> setClientCertificateRules(
    List<Map<String, dynamic>> rules,
  ) async {
    await _setJsonRules(
      rules,
      _bindings.SetClientCertificateRulesJSON,
      'client certificate rules',
    );
  }

  Future<void> _setJsonRules(
    List<Map<String, dynamic>> rules,
    int Function(Pointer<Char>) setter,
    String label,
  ) async {
    final jsonStr = jsonEncode(rules);
    final jsonPtr = jsonStr.toNativeUtf8();
    try {
      final result = setter(jsonPtr.cast());
      ensureNativeCallSucceeded(result, 'set $label');
    } finally {
      malloc.free(jsonPtr);
    }
  }

  ProxyBindings get _bindings {
    _bindingsInstance ??= ProxyBindings(_loadLibrary());
    return _bindingsInstance!;
  }

  DynamicLibrary _loadLibrary() {
    final cachedLibrary = _libraryInstance;
    if (cachedLibrary != null) {
      return cachedLibrary;
    }

    final status = availability;
    final loadedLibrary = _libraryInstance;
    if (status.isAvailable && loadedLibrary != null) {
      return loadedLibrary;
    }
    if (!status.supportsCurrentPlatform) {
      throw UnsupportedError('ProxyPlugin is not supported on this platform.');
    }

    throw StateError(
      status.failureReason ?? 'ProxyPlugin native library is not available.',
    );
  }

  ProxyPluginAvailability _detectAvailability() {
    final resolution = _libraryResolver.resolve();
    _libraryInstance = resolution.library;
    return resolution.availability;
  }

  @visibleForTesting
  static void ensureNativeCallSucceeded(int result, String label) {
    if (result != 0) {
      throw Exception('Failed to $label, error code: $result');
    }
  }

  static void _validatePort(int port) {
    if (port < 1 || port > 65535) {
      throw RangeError.range(port, 1, 65535, 'port');
    }
  }
}
