import 'dart:async';

import 'src/ai_run_bridge.dart';
import 'src/mobile_tunnel_bridge.dart';
import 'src/proxy_runtime_core.dart';
import 'src/proxy_runtime_transport.dart';
import 'src/runtime_models.dart';

export 'src/ai_run_bridge.dart';
export 'src/mobile_tunnel_bridge.dart';
export 'src/proxy_runtime_transport.dart';
export 'src/runtime_library_resolver.dart'
    show ProxyRuntimeCompatibility, ProxyRuntimeCompatibilityReport;
export 'src/runtime_models.dart';

class ProxyPlugin {
  static final ProxyRuntimeCore _runtimeCore = ProxyRuntimeCore();

  static void installRuntime(ProxyRuntimeTransport transport) {
    _runtimeCore.installRuntime(transport);
  }

  static ForceSniffAiRunBridge createAiRunBridge() =>
      ForceSniffAiRunBridge(_runtimeCore.transport);

  static MobileTunnelBridge createMobileTunnelBridge() {
    if (nativeManifest?.features.contains('mobile_http3_source') != true) {
      throw UnsupportedError(
        'The loaded MITM runtime does not support mobile QUIC sources.',
      );
    }
    return MobileTunnelBridge(_runtimeCore.transport);
  }

  static bool get hasEventLanes => _runtimeCore.hasEventLanes;

  static bool get isSupported => _runtimeCore.isSupported;

  static ProxyPluginAvailability get availability => _runtimeCore.availability;
  static ProxyRuntimeNativeManifest? get nativeManifest =>
      _runtimeCore.nativeManifest;

  static ProxyPluginAvailability refreshAvailability() {
    return _runtimeCore.refreshAvailability();
  }

  static Future<void> startProxy(int port) {
    return _runtimeCore.startProxy(port);
  }

  static Future<void> setListenPolicy(Map<String, dynamic> policy) {
    return _runtimeCore.setListenPolicy(policy);
  }

  static Future<void> setCertificate(String certPath, String keyPath) {
    return _runtimeCore.setCertificate(certPath, keyPath);
  }

  static void registerCallback(
    FutureOr<void> Function(int id, String type, Map<String, dynamic> payload) callback,
  ) {
    _runtimeCore.registerCallback(callback);
  }

  static void clearCallback() {
    _runtimeCore.clearCallback();
  }

  static void resumeRequest(int id, String actionJson) {
    _runtimeCore.resumeRequest(id, actionJson);
  }

  static void setRequestInterceptionEnabled(bool enabled) {
    _runtimeCore.setRequestInterceptionEnabled(enabled);
  }

  static Future<void> stopProxy() {
    return _runtimeCore.stopProxy();
  }

  static Future<void> setSSLBypassList(List<String> domains) {
    return _runtimeCore.setSSLBypassList(domains);
  }

  static void setUpstreamProxy(String proxyURL) {
    _runtimeCore.setUpstreamProxy(proxyURL);
  }

  static Future<void> setUpstreamProxyBypassList(List<String> patterns) {
    return _runtimeCore.setUpstreamProxyBypassList(patterns);
  }

  static Future<void> setGatewayDomainRules(List<Map<String, dynamic>> rules) =>
      _runtimeCore.setGatewayDomainRules(rules);

  static bool get supportsGatewayDomainRules =>
      _runtimeCore.supportsGatewayDomainRules;

  static Future<void> setWebSocketFrameRules(List<Map<String, dynamic>> rules) {
    return _runtimeCore.setWebSocketFrameRules(rules);
  }

  static Future<void> setSseRewriteRules(List<Map<String, dynamic>> rules) {
    return _runtimeCore.setSseRewriteRules(rules);
  }

  static Future<bool> sendWebSocketMessage(
    int requestId,
    String direction,
    int opcode,
    String payloadBase64,
  ) {
    return _runtimeCore.sendWebSocketMessage(
      requestId,
      direction,
      opcode,
      payloadBase64,
    );
  }

  static Future<Map<String, Object?>> setCaptureMode(
    Map<String, dynamic> mode,
  ) => _runtimeCore.setCaptureMode(mode);

  static Map<String, Object?> captureModeState() =>
      _runtimeCore.captureModeState();

  static Future<void> setThrottleConfig(Map<String, dynamic>? config) {
    return _runtimeCore.setThrottleConfig(config);
  }

  static Future<void> setDnsOverrides(Map<String, String> overrides) {
    return _runtimeCore.setDnsOverrides(overrides);
  }

  static Map<String, dynamic>? inspectNetworkRoutingRules(
    Map<String, dynamic> rules,
  ) => _runtimeCore.inspectNetworkRoutingRules(rules);

  static Future<void> setReverseProxyRules(List<Map<String, dynamic>> rules) {
    return _runtimeCore.setReverseProxyRules(rules);
  }

  static Future<void> setPortForwardRules(List<Map<String, dynamic>> rules) {
    return _runtimeCore.setPortForwardRules(rules);
  }

  static Future<void> setClientCertificateRules(
    List<Map<String, dynamic>> rules,
  ) {
    return _runtimeCore.setClientCertificateRules(rules);
  }
}
