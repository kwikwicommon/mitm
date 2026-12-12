/// Host-owned runtime commands and bounded event queues. The proxy package
/// does not register or open a native asset.
abstract interface class ProxyRuntimeTransport {
  bool get supportsProxyPlatform;

  /// A platform asset description for diagnostics, not a path to reopen.
  String get assetDescription;

  /// Reads the proxy domain manifest after host ABI negotiation.
  Map<String, dynamic> proxyManifest();

  /// Commands are synchronous at the transport boundary. The domain adapter
  /// owns each payload and interprets its result.
  Object? command(
    String domain,
    String operation, {
    Object? payload,
    int? generation,
  });

  Future<Object?> commandAsync(
    String domain,
    String operation, {
    Object? payload,
    int? generation,
  });

  /// Opens a new cursor and invalidates any retired cursor for this lane.
  int openEventLane(String lane);

  /// A bounded, nonblocking read of events belonging to this cursor.
  Future<ProxyRuntimeEventBatch> drainEvents(
    String lane,
    int generation, {
    required int limit,
  });

  /// Stops event delivery for this cursor and releases retained buffers.
  void closeEventLane(String lane, int generation);
}

class ProxyRuntimeEventBatch {
  const ProxyRuntimeEventBatch({
    required this.generation,
    required this.events,
    required this.dropped,
    required this.hasMore,
    this.commit,
  });

  final int generation;
  final List<Map<String, dynamic>> events;
  final int dropped;
  final bool hasMore;
  final Future<void> Function()? commit;
}

class ProxyRuntimeCommandException implements Exception {
  const ProxyRuntimeCommandException({
    required this.code,
    required this.message,
  });

  final String code;
  final String message;

  @override
  String toString() => 'ProxyRuntimeCommandException($code): $message';
}
