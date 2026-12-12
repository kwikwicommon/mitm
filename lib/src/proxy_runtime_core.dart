import 'dart:async';
import 'dart:convert';

import 'package:debug_logger/debug_logger.dart';
import 'package:meta/meta.dart';

import 'proxy_runtime_transport.dart';
import 'runtime_library_resolver.dart';
import 'runtime_models.dart';

typedef _ProxyEventCallback = FutureOr<void> Function(
  int id,
  String type,
  Map<String, dynamic> payload,
);

/// Adapts typed proxy calls to an application-owned runtime.
class ProxyRuntimeCore {
  ProxyRuntimeCore({ProxyRuntimeTransport? transport}) : _transport = transport;

  static const _pollInterval = Duration(milliseconds: 12);
  static const _laneLimits = <String, int>{
    'breakpoint': 32,
    'control': 16,
    'capture': 64,
  };
  static const _captureBatchesPerTick = 2;

  ProxyRuntimeTransport? _transport;
  ProxyPluginAvailability? _availability;
  Map<String, int> _cursors = const {};
  Timer? _pollTimer;

  bool get hasEventLanes =>
      _pollTimer?.isActive == true && _laneLimits.keys.every(_cursors.containsKey);

  void installRuntime(ProxyRuntimeTransport transport) {
    if (identical(_transport, transport)) return;
    clearCallback();
    _transport = transport;
    _availability = null;
  }

  ProxyRuntimeTransport get transport =>
      _transport ??
      (throw StateError('Install the host native runtime first.'));

  ProxyPluginAvailability get availability =>
      _availability ??= _detectAvailability();

  bool get isSupported => availability.isAvailable;

  ProxyRuntimeNativeManifest? get nativeManifest => availability.nativeManifest;

  ProxyPluginAvailability refreshAvailability() {
    if (_cursors.isEmpty) _availability = null;
    return availability;
  }

  ProxyPluginAvailability _detectAvailability() {
    final host = _transport;
    if (host == null || !host.supportsProxyPlatform) {
      return ProxyPluginAvailability(
        supportsCurrentPlatform: false,
        canLoadNativeLibrary: false,
        failureKind: ProxyRuntimeLoadFailureKind.unsupportedPlatform,
        failureReason: host == null
            ? 'The application has not installed a native runtime.'
            : 'The host does not provide local proxy capture on this platform.',
      );
    }

    try {
      final manifest = ProxyRuntimeNativeManifest.fromJson(
        host.proxyManifest(),
      );
      final validation = ProxyRuntimeCompatibility.validate(
        hasSymbol: (_) => true,
        manifestVersion: manifest.manifestVersion,
        abiVersion: manifest.abi,
        runtimeVersion: manifest.version,
        features: manifest.features,
        featureVersions: manifest.featureVersions,
        bodyLimits: manifest.bodyLimits,
      );
      if (!validation.isCompatible) {
        return ProxyPluginAvailability(
          supportsCurrentPlatform: true,
          canLoadNativeLibrary: false,
          nativeManifest: manifest,
          failureKind: ProxyRuntimeLoadFailureKind.manifestIncompatible,
          failureReason: validation.failureReason,
          attemptedLibraryPaths: [host.assetDescription],
        );
      }
      return ProxyPluginAvailability(
        supportsCurrentPlatform: true,
        canLoadNativeLibrary: true,
        loadedLibraryPath: host.assetDescription,
        attemptedLibraryPaths: [host.assetDescription],
        nativeManifest: manifest,
      );
    } on FormatException catch (error) {
      return ProxyPluginAvailability(
        supportsCurrentPlatform: true,
        canLoadNativeLibrary: false,
        failureKind: ProxyRuntimeLoadFailureKind.manifestIncompatible,
        failureReason: error.message,
        attemptedLibraryPaths: [host.assetDescription],
      );
    } catch (error) {
      return ProxyPluginAvailability(
        supportsCurrentPlatform: true,
        canLoadNativeLibrary: false,
        failureKind: ProxyRuntimeLoadFailureKind.loadFailed,
        failureReason: error.toString(),
        attemptedLibraryPaths: [host.assetDescription],
      );
    }
  }

  ProxyRuntimeTransport get _usableTransport {
    if (!isSupported) {
      throw StateError(
        availability.failureReason ?? 'Proxy runtime is unavailable.',
      );
    }
    return transport;
  }

  Object? _command(String operation, [Object? payload]) =>
      _usableTransport.command('proxy', operation, payload: payload);

  Future<void> _set(String operation, Object? payload) async {
    await _usableTransport.commandAsync('proxy', operation, payload: payload);
  }

  Future<void> startProxy(int port) async {
    if (port < 1 || port > 65535) {
      throw RangeError.range(port, 1, 65535, 'port');
    }
    await _usableTransport.commandAsync(
      'proxy',
      'start',
      payload: {'port': port},
    );
  }

  Future<void> stopProxy() async {
    final host = _usableTransport;
    clearCallback();
    await host.commandAsync('proxy', 'stop');
  }

  Future<void> setCertificate(String certPath, String keyPath) =>
      _set('set_certificate', {'certPath': certPath, 'keyPath': keyPath});

  void registerCallback(_ProxyEventCallback callback) {
    clearCallback();
    final host = _usableTransport;
    final cursors = <String, int>{};
    try {
      for (final lane in _laneLimits.keys) {
        cursors[lane] = host.openEventLane(lane);
      }
    } catch (_) {
      _closeCursors(host, cursors);
      rethrow;
    }
    _cursors = cursors;
    final draining = <(String, int)>{};
    final reportedDrops = <String, int>{};
    _pollTimer = Timer.periodic(_pollInterval, (_) {
      for (final lane in _laneLimits.entries) {
        final cursor = cursors[lane.key];
        if (cursor == null) continue;
        final key = (lane.key, cursor);
        if (draining.add(key)) {
          unawaited(
            _drain(
              host,
              cursors,
              draining,
              reportedDrops,
              key,
              lane.value,
              callback,
            ),
          );
        }
      }
    });
  }

  Future<void> _drain(
    ProxyRuntimeTransport host,
    Map<String, int> cursors,
    Set<(String, int)> draining,
    Map<String, int> reportedDrops,
    (String, int) key,
    int limit,
    _ProxyEventCallback callback,
  ) async {
    try {
      final maxBatches = key.$1 == 'capture' ? _captureBatchesPerTick : 1;
      for (var index = 0; index < maxBatches; index++) {
        if (!identical(_cursors, cursors)) return;
        final batch = await host.drainEvents(key.$1, key.$2, limit: limit);
        if (!identical(_cursors, cursors) || batch.generation != key.$2) return;
        final newDrops = batch.dropped - (reportedDrops[key.$1] ?? 0);
        if (newDrops > 0) {
          reportedDrops[key.$1] = batch.dropped;
          logger.w('Native proxy lane ${key.$1} dropped $newDrops events.');
        }
        final receipts = <Future<void>>[];
        for (final event in batch.events) {
          if (!identical(_cursors, cursors)) return;
          final id = event['id'];
          final type = event['type'];
          final payload = event['payload'];
          if (id is! int ||
              type is! String ||
              payload is! Map<String, dynamic>) {
            continue;
          }
          final receipt = Future<void>.sync(() => callback(id, type, payload));
          if (batch.commit != null) {
            receipts.add(receipt);
          } else {
            unawaited(receipt.catchError((Object error) {
              logger.w('Proxy event handler failed: ${error.runtimeType}');
            }));
          }
        }
        if (batch.commit case final commit?) {
          await Future.wait(receipts);
          if (!identical(_cursors, cursors)) return;
          await commit();
        }
        if (!batch.hasMore || index + 1 == maxBatches) break;
        // Let control and breakpoint timers run between bounded capture polls.
        await Future<void>.delayed(Duration.zero);
      }
    } catch (error) {
      if (identical(_cursors, cursors)) {
        logger.w('Native proxy lane ${key.$1} read failed: ${error.runtimeType}');
        cursors.remove(key.$1);
        _closeCursors(host, {key.$1: key.$2});
        if (cursors.isEmpty) {
          _pollTimer?.cancel();
          _pollTimer = null;
        }
      }
    } finally {
      draining.remove(key);
    }
  }

  void clearCallback() {
    _pollTimer?.cancel();
    _pollTimer = null;
    final active = _cursors;
    _cursors = const {};
    final host = _transport;
    if (host != null) _closeCursors(host, active);
  }

  void _closeCursors(ProxyRuntimeTransport host, Map<String, int> cursors) {
    for (final cursor in cursors.entries) {
      try {
        host.closeEventLane(cursor.key, cursor.value);
      } catch (error) {
        logger.w('Native proxy event close failed: $error');
      }
    }
  }

  void resumeRequest(int id, String actionJson) {
    _command('resume', {'id': id, 'action': jsonDecode(actionJson)});
  }

  void setRequestInterceptionEnabled(bool enabled) {
    _command('set_interception', {'enabled': enabled});
  }

  Future<void> setSSLBypassList(List<String> domains) =>
      _set('set_ssl_bypass', domains);

  void setUpstreamProxy(String proxyURL) {
    _command('set_upstream_proxy', proxyURL);
  }

  Future<void> setUpstreamProxyBypassList(List<String> patterns) =>
      _set('set_upstream_bypass', patterns);

  Future<void> setWebSocketFrameRules(List<Map<String, dynamic>> rules) =>
      _set('set_websocket_rules', rules);

  Future<void> setGatewayDomainRules(List<Map<String, dynamic>> rules) =>
      _set('set_gateway_rules', rules);

  bool get supportsGatewayDomainRules =>
      nativeManifest?.features.contains('gateway_domain_rules') == true;

  Future<void> setSseRewriteRules(List<Map<String, dynamic>> rules) =>
      _set('set_sse_rules', rules);

  Future<bool> sendWebSocketMessage(
    int requestId,
    String direction,
    int opcode,
    String payloadBase64,
  ) async =>
      _command('send_websocket', {
        'requestId': requestId,
        'direction': direction,
        'opcode': opcode,
        'payloadBase64': payloadBase64,
      }) ==
      true;

  Future<void> setListenPolicy(Map<String, dynamic> policy) =>
      _set('set_listen_policy', policy);

  Future<void> setThrottleConfig(Map<String, dynamic>? config) =>
      _set('set_throttle', config ?? const <String, dynamic>{});

  Future<void> setDnsOverrides(Map<String, String> overrides) =>
      _set('set_dns_overrides', overrides);

  Map<String, dynamic>? inspectNetworkRoutingRules(Map<String, dynamic> rules) {
    if (!isSupported) return null;
    final response = _command('inspect_routing', rules);
    return Map<String, dynamic>.from(response as Map);
  }

  Future<void> setReverseProxyRules(List<Map<String, dynamic>> rules) =>
      _set('set_reverse_proxy_rules', rules);

  Future<void> setPortForwardRules(List<Map<String, dynamic>> rules) =>
      _set('set_port_forward_rules', rules);

  Future<void> setClientCertificateRules(List<Map<String, dynamic>> rules) =>
      _set('set_client_certificate_rules', rules);

  Future<Map<String, Object?>> setCaptureMode(Map<String, dynamic> mode) async {
    final message = await _usableTransport.commandAsync(
      'proxy',
      'set_capture_mode',
      payload: mode,
    ) as String;
    final state =
        nativeManifest?.features.contains('capture_mode_state') == true
        ? captureModeState()
        : null;
    return {
      'message': message,
      'accepted': !message.startsWith('capture mode rejected:'),
      'http3Listening': state?['http3Listening'] == true,
    };
  }

  Map<String, Object?> captureModeState() =>
      Map<String, Object?>.from(_command('capture_mode_state') as Map);

  @visibleForTesting
  static void ensureNativeCallSucceeded(int result, String label) {
    if (result != 0) {
      throw Exception('Failed to $label, error code: $result');
    }
  }
}
