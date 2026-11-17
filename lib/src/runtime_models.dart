import 'dart:convert';

enum ProxyRuntimeLoadFailureKind {
  unsupportedPlatform,
  pathMissing,
  architectureMismatch,
  loadFailed,
  symbolMissing,
  manifestIncompatible,
}

enum ProxyRuntimeBridgeMode {
  embeddedDynamicLibrary,
  sidecarProcess,
}

class ProxyPluginAvailability {
  final bool supportsCurrentPlatform;
  final bool canLoadNativeLibrary;
  final String? failureReason;
  final ProxyRuntimeLoadFailureKind? failureKind;
  final String? loadedLibraryPath;
  final List<String> attemptedLibraryPaths;
  final ProxyRuntimeBridgeMode bridgeMode;
  final ProxyRuntimeNativeManifest? nativeManifest;

  const ProxyPluginAvailability({
    required this.supportsCurrentPlatform,
    required this.canLoadNativeLibrary,
    this.failureReason,
    this.failureKind,
    this.loadedLibraryPath,
    this.attemptedLibraryPaths = const <String>[],
    this.bridgeMode = ProxyRuntimeBridgeMode.embeddedDynamicLibrary,
    this.nativeManifest,
  });

  bool get isAvailable => supportsCurrentPlatform && canLoadNativeLibrary;
  String? get runtimeVersion => nativeManifest?.version;
  int? get runtimeAbi => nativeManifest?.abi;
  List<String> get runtimeFeatures =>
      nativeManifest?.features ?? const <String>[];
}

class ProxyRuntimeNativeManifest {
  final int? manifestVersion;
  final String version;
  final int? abi;
  final List<String> features;
  final Map<String, int> featureVersions;
  final Map<String, int> bodyLimits;

  const ProxyRuntimeNativeManifest({
    required this.manifestVersion,
    required this.version,
    required this.abi,
    this.features = const <String>[],
    this.featureVersions = const <String, int>{},
    this.bodyLimits = const <String, int>{},
  });

  factory ProxyRuntimeNativeManifest.fromJson(Map<String, dynamic> json) {
    return ProxyRuntimeNativeManifest(
      manifestVersion: _parseOptionalManifestInt(
        json['manifestVersion'],
        'manifestVersion',
      ),
      version: _parseManifestString(json['version'], 'version'),
      abi: _parseOptionalManifestInt(json['abi'], 'abi'),
      features: _parseStringList(json['features'], 'features'),
      featureVersions: _parseIntMap(
        json['featureVersions'],
        'featureVersions',
      ),
      bodyLimits: _parseIntMap(json['bodyLimits'], 'bodyLimits'),
    );
  }
}

String _parseManifestString(Object? rawValue, String field) {
  if (rawValue == null) {
    return '';
  }
  if (rawValue is String) {
    return rawValue;
  }
  throw FormatException(
    'Native runtime manifest field "$field" must be a string.',
  );
}

int? _parseOptionalManifestInt(Object? rawValue, String field) {
  if (rawValue == null) {
    return null;
  }
  if (rawValue is int) {
    return rawValue;
  }
  throw FormatException(
    'Native runtime manifest field "$field" must be an integer.',
  );
}

List<String> _parseStringList(Object? rawValue, String field) {
  if (rawValue == null) {
    return const <String>[];
  }
  if (rawValue is! List) {
    throw FormatException(
      'Native runtime manifest field "$field" must be a list.',
    );
  }

  final result = <String>[];
  for (final value in rawValue) {
    if (value is! String) {
      throw FormatException(
        'Native runtime manifest field "$field" must contain strings.',
      );
    }
    result.add(value);
  }
  return List<String>.unmodifiable(result);
}

Map<String, int> _parseIntMap(Object? rawValue, String field) {
  if (rawValue == null) {
    return const <String, int>{};
  }
  if (rawValue is! Map) {
    throw FormatException(
      'Native runtime manifest field "$field" must be an object.',
    );
  }

  final result = <String, int>{};
  for (final entry in rawValue.entries) {
    if (entry.key is! String) {
      throw FormatException(
        'Native runtime manifest field "$field" must use string keys.',
      );
    }
    final value = entry.value;
    if (value is! int) {
      throw FormatException(
        'Native runtime manifest field "$field" must contain integer values.',
      );
    }
    result[entry.key as String] = value;
  }
  return Map<String, int>.unmodifiable(result);
}

class RequestData {
  final int id;
  final String method;
  final String url;
  final Map<String, String> headers;
  final List<HeaderEntryData> headerEntries;
  final String body;
  final String? bodyBase64;
  final int bodySize;
  final bool bodyTruncated;
  final String? contentEncoding;
  final DateTime timestamp;
  final String host;
  final String path;
  final String query;
  final String protocol;
  final String? protocolVersion;
  final bool isWebSocket;
  final bool isSSE;
  final String? clientAddress;
  final int? clientPort;
  final Map<String, dynamic>? trafficPolicy;
  final Map<String, dynamic>? sourceProvenance;

  RequestData({
    this.id = 0,
    required this.method,
    required this.url,
    required this.headers,
    required this.headerEntries,
    required this.body,
    this.bodyBase64,
    required this.bodySize,
    required this.bodyTruncated,
    this.contentEncoding,
    required this.timestamp,
    required this.host,
    required this.path,
    required this.query,
    required this.protocol,
    this.protocolVersion,
    this.isWebSocket = false,
    this.isSSE = false,
    this.clientAddress,
    this.clientPort,
    this.trafficPolicy,
    this.sourceProvenance,
  });

  factory RequestData.fromJson(Map<String, dynamic> json) {
    final headerEntries = _parseHeaderEntries(json['headerEntries']);
    return RequestData(
      id: _readRequiredInt(json, 'id'),
      method: _readRequiredString(json, 'method'),
      url: _readRequiredString(json, 'url'),
      headers: _parseHeaderMap(json['headers'], headerEntries),
      headerEntries: headerEntries,
      body: _readString(json, 'body'),
      bodyBase64: _readOptionalString(json, 'bodyBase64'),
      bodySize: _readInt(json, 'bodySize'),
      bodyTruncated: _readBool(json, 'bodyTruncated'),
      contentEncoding: _readOptionalString(json, 'contentEncoding'),
      timestamp: _readRequiredDateTime(json, 'timestamp'),
      host: _readRequiredString(json, 'host'),
      path: _readRequiredString(json, 'path'),
      query: _readRequiredString(json, 'query'),
      protocol: _readRequiredString(json, 'protocol'),
      protocolVersion: _readOptionalString(json, 'protocolVersion'),
      isWebSocket: _readBool(json, 'isWebSocket'),
      isSSE: _readBool(json, 'isSSE'),
      clientAddress: _readOptionalString(json, 'clientAddress'),
      clientPort: _readOptionalInt(json, 'clientPort'),
      trafficPolicy: _parseJsonMap(json['trafficPolicy']),
      sourceProvenance: _parseOptionalJsonMap(json['sourceProvenance']),
    );
  }
}

class ResponseData {
  final int requestId;
  final int statusCode;
  final Map<String, String> headers;
  final List<HeaderEntryData> headerEntries;
  final String body;
  final String? bodyBase64;
  final int bodySize;
  final bool bodyTruncated;
  final String? contentEncoding;
  final int duration;
  final DateTime? timestamp;
  final String? protocolVersion;
  final bool isWebSocket;
  final bool isSSE;
  final Map<String, dynamic>? tlsInfo;
  final Map<String, dynamic>? timing;
  final Map<String, dynamic>? trafficPolicy;
  final Map<String, dynamic>? sourceProvenance;

  ResponseData({
    required this.requestId,
    required this.statusCode,
    required this.headers,
    required this.headerEntries,
    required this.body,
    this.bodyBase64,
    required this.bodySize,
    required this.bodyTruncated,
    this.contentEncoding,
    required this.duration,
    this.timestamp,
    this.protocolVersion,
    this.isWebSocket = false,
    this.isSSE = false,
    this.tlsInfo,
    this.timing,
    this.trafficPolicy,
    this.sourceProvenance,
  });

  factory ResponseData.fromJson(Map<String, dynamic> json) {
    final headerEntries = _parseHeaderEntries(json['headerEntries']);
    return ResponseData(
      requestId: _readRequiredInt(json, 'requestId'),
      statusCode: _readRequiredInt(json, 'statusCode'),
      headers: _parseHeaderMap(json['headers'], headerEntries),
      headerEntries: headerEntries,
      body: _readString(json, 'body'),
      bodyBase64: _readOptionalString(json, 'bodyBase64'),
      bodySize: _readInt(json, 'bodySize'),
      bodyTruncated: _readBool(json, 'bodyTruncated'),
      contentEncoding: _readOptionalString(json, 'contentEncoding'),
      duration: _readRequiredInt(json, 'duration'),
      timestamp: _readDateTime(json, 'timestamp'),
      protocolVersion: _readOptionalString(json, 'protocolVersion'),
      isWebSocket: _readBool(json, 'isWebSocket'),
      isSSE: _readBool(json, 'isSSE'),
      tlsInfo: _parseJsonMap(json['tlsInfo']),
      timing: _parseJsonMap(json['timing']),
      trafficPolicy: _parseJsonMap(json['trafficPolicy']),
      sourceProvenance: _parseOptionalJsonMap(json['sourceProvenance']),
    );
  }
}

class HeaderEntryData {
  final String name;
  final String value;

  const HeaderEntryData({required this.name, required this.value});

  factory HeaderEntryData.fromJson(Map<String, dynamic> json) {
    return HeaderEntryData(
      name: json['name'] as String? ?? '',
      value: json['value'] as String? ?? '',
    );
  }
}

List<HeaderEntryData> _parseHeaderEntries(Object? rawValue) {
  if (rawValue is! List) {
    return const <HeaderEntryData>[];
  }

  return rawValue
      .whereType<Map>()
      .map(
        (entry) => HeaderEntryData.fromJson(
          Map<String, dynamic>.from(entry),
        ),
      )
      .toList();
}

Map<String, String> _parseHeaderMap(
  Object? rawHeaders,
  List<HeaderEntryData> headerEntries,
) {
  if (rawHeaders is Map) {
    return rawHeaders.map(
      (key, value) => MapEntry(key.toString(), value?.toString() ?? ''),
    );
  }

  final folded = <String, List<String>>{};
  final originalNames = <String, String>{};
  for (final entry in headerEntries) {
    final normalizedName = entry.name.toLowerCase();
    folded.putIfAbsent(normalizedName, () => <String>[]).add(entry.value);
    originalNames.putIfAbsent(normalizedName, () => entry.name);
  }

  final result = <String, String>{};
  for (final entry in folded.entries) {
    result[originalNames[entry.key] ?? entry.key] = entry.value.join(', ');
  }
  return result;
}

Map<String, dynamic>? _parseJsonMap(Object? rawValue) {
  if (rawValue is Map<String, dynamic>) {
    return rawValue;
  }
  if (rawValue is Map) {
    return Map<String, dynamic>.from(rawValue);
  }
  return null;
}

Map<String, dynamic>? _parseOptionalJsonMap(Object? rawValue) {
  final parsed = _parseJsonMap(rawValue);
  if (parsed == null || parsed.isEmpty) {
    return null;
  }
  return parsed;
}

String _readRequiredString(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value is String) {
    return value;
  }
  throw FormatException('Native proxy field "$field" must be a string.');
}

String _readString(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value == null) {
    return '';
  }
  if (value is String) {
    return value;
  }
  throw FormatException('Native proxy field "$field" must be a string.');
}

String? _readOptionalString(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value == null) {
    return null;
  }
  if (value is String) {
    return value;
  }
  throw FormatException(
    'Native proxy field "$field" must be a string when present.',
  );
}

int _readRequiredInt(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value is int) {
    return value;
  }
  throw FormatException('Native proxy field "$field" must be an integer.');
}

int _readInt(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value == null) {
    return 0;
  }
  if (value is int) {
    return value;
  }
  throw FormatException('Native proxy field "$field" must be an integer.');
}

int? _readOptionalInt(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value == null) {
    return null;
  }
  if (value is int) {
    return value;
  }
  throw FormatException(
    'Native proxy field "$field" must be an integer when present.',
  );
}

bool _readBool(Map<String, dynamic> json, String field) {
  final value = json[field];
  if (value == null) {
    return false;
  }
  if (value is bool) {
    return value;
  }
  throw FormatException('Native proxy field "$field" must be a boolean.');
}

DateTime _readRequiredDateTime(Map<String, dynamic> json, String field) {
  final value = _readRequiredString(json, field);
  final parsed = DateTime.tryParse(value);
  if (parsed == null) {
    throw FormatException(
      'Native proxy field "$field" must be an ISO-8601 timestamp.',
    );
  }
  return parsed;
}

DateTime? _readDateTime(Map<String, dynamic> json, String field) {
  final value = _readOptionalString(json, field);
  if (value == null) {
    return null;
  }
  final parsed = DateTime.tryParse(value);
  if (parsed == null) {
    throw FormatException(
      'Native proxy field "$field" must be an ISO-8601 timestamp.',
    );
  }
  return parsed;
}

Map<String, dynamic> decodeProxyJson(String jsonValue) {
  final decoded = json.decode(jsonValue);
  if (decoded is! Map) {
    throw const FormatException('Native proxy payload must be a JSON object.');
  }
  return Map<String, dynamic>.from(decoded);
}
