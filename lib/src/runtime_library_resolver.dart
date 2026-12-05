class ProxyRuntimeCompatibility {
  static const int currentManifestVersion = 1;
  static const String minimumRuntimeVersion = '1.3.0';
  static const int currentAbiVersion = 4;
  static const int minimumAbiVersion = 4;
  static const List<String> requiredFeatures = <String>[
    'request_callback',
    'response_callback',
    'callback_lifecycle',
    'resume_action',
    'body_preview_limit',
    'sse_rewrite_limit',
    'websocket_frame_policy',
    'websocket_send',
    'throttle',
    'dns_override',
    'upstream_proxy',
    'reverse_proxy',
    'port_forward',
    'client_certificate',
    'routing_inspection',
  ];
  static const Map<String, int> requiredFeatureVersions = <String, int>{
    'request_callback': 1,
    'response_callback': 1,
    'callback_lifecycle': 2,
    'resume_action': 1,
    'body_preview_limit': 1,
    'sse_rewrite_limit': 1,
    'websocket_frame_policy': 1,
    'websocket_send': 1,
    'throttle': 1,
    'dns_override': 1,
    'upstream_proxy': 1,
    'reverse_proxy': 1,
    'port_forward': 1,
    'client_certificate': 1,
    'routing_inspection': 1,
  };
  static const List<String> requiredBodyLimitKeys = <String>[
    'capturedBodyPreviewBytes',
    'gatewayBufferedRequestBodySize',
    'streamLargeBodiesThresholdBytes',
    'sseRewriteBodyBytes',
    'webSocketFramePayloadBytes',
    'webSocketSessionPayloadBytes',
    'webSocketSessionFrameCount',
  ];
  static const List<String> requiredSymbols = <String>[
    'forcesniff_execute',
    'forcesniff_free',
  ];

  const ProxyRuntimeCompatibility._();

  static ProxyRuntimeCompatibilityReport validate({
    required bool Function(String symbolName) hasSymbol,
    int? manifestVersion,
    required int? abiVersion,
    String? runtimeVersion,
    Iterable<String> features = const <String>[],
    Map<String, int> featureVersions = const <String, int>{},
    Map<String, int> bodyLimits = const <String, int>{},
  }) {
    final issues = <String>[];
    for (final symbol in requiredSymbols) {
      if (!hasSymbol(symbol)) {
        issues.add('Missing native runtime symbol: $symbol.');
      }
    }

    if (manifestVersion == null) {
      issues.add('Native runtime manifest version is unavailable.');
    } else if (manifestVersion != currentManifestVersion) {
      issues.add(
        'Native runtime manifest version $manifestVersion is not supported by manifest contract $currentManifestVersion.',
      );
    }

    if (abiVersion == null) {
      issues.add('Native runtime ABI version is unavailable.');
    } else if (abiVersion < minimumAbiVersion) {
      issues.add(
        'Native runtime ABI version $abiVersion is older than the minimum supported $minimumAbiVersion.',
      );
    } else if (abiVersion > currentAbiVersion) {
      issues.add(
        'Native runtime ABI version $abiVersion is newer than the supported $currentAbiVersion.',
      );
    }

    if (runtimeVersion == null || runtimeVersion.trim().isEmpty) {
      issues.add('Native runtime version is unavailable.');
    } else if (!_isSemanticVersion(runtimeVersion)) {
      issues.add(
        'Native runtime version "$runtimeVersion" is not a supported semantic version.',
      );
    } else if (_compareSemanticVersion(runtimeVersion, minimumRuntimeVersion) <
        0) {
      issues.add(
        'Native runtime version $runtimeVersion is older than the minimum supported $minimumRuntimeVersion.',
      );
    }

    final featureList = features.toList(growable: false);
    final featureSet = featureList.toSet();
    if (featureList.length != featureSet.length) {
      issues.add('Native runtime manifest contains duplicate features.');
    }
    for (final feature in featureList) {
      if (!RegExp(r'^[a-z][a-z0-9_]*$').hasMatch(feature)) {
        issues.add(
          'Native runtime feature "$feature" is not a supported feature identifier.',
        );
      }
    }

    for (final feature in requiredFeatures) {
      if (!featureSet.contains(feature)) {
        issues.add('Missing native runtime feature: $feature.');
      }
    }

    for (final entry in requiredFeatureVersions.entries) {
      final featureVersion = featureVersions[entry.key];
      if (featureVersion == null) {
        issues.add(
          'Native runtime feature "${entry.key}" does not declare a version.',
        );
      } else if (featureVersion < entry.value) {
        issues.add(
          'Native runtime feature "${entry.key}" version $featureVersion is older than the required ${entry.value}.',
        );
      }
    }
    for (final feature in featureVersions.keys) {
      if (!featureSet.contains(feature)) {
        issues.add(
          'Native runtime feature version declared for unavailable feature: $feature.',
        );
      }
    }

    for (final key in requiredBodyLimitKeys) {
      final value = bodyLimits[key];
      if (value == null || value <= 0) {
        issues.add('Native runtime body limit "$key" is unavailable.');
      }
    }

    return ProxyRuntimeCompatibilityReport(issues: List.unmodifiable(issues));
  }

  static bool _isSemanticVersion(String value) {
    return _SemanticVersion.tryParse(value) != null;
  }

  static int _compareSemanticVersion(String left, String right) {
    final leftVersion = _SemanticVersion.tryParse(left);
    final rightVersion = _SemanticVersion.tryParse(right);
    if (leftVersion == null || rightVersion == null) {
      return 0;
    }
    return leftVersion.compareTo(rightVersion);
  }
}

class _SemanticVersion {
  final int major;
  final int minor;
  final int patch;
  final List<String> preRelease;

  const _SemanticVersion({
    required this.major,
    required this.minor,
    required this.patch,
    required this.preRelease,
  });

  static final RegExp _pattern = RegExp(
    r'^(\d+)\.(\d+)\.(\d+)'
    r'(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?'
    r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$',
  );

  static _SemanticVersion? tryParse(String value) {
    final match = _pattern.firstMatch(value);
    if (match == null) {
      return null;
    }

    return _SemanticVersion(
      major: int.parse(match.group(1)!),
      minor: int.parse(match.group(2)!),
      patch: int.parse(match.group(3)!),
      preRelease: match.group(4)?.split('.') ?? const <String>[],
    );
  }

  int compareTo(_SemanticVersion other) {
    final coreParts = <int>[major, minor, patch];
    final otherCoreParts = <int>[other.major, other.minor, other.patch];
    for (var index = 0; index < coreParts.length; index += 1) {
      final diff = coreParts[index].compareTo(otherCoreParts[index]);
      if (diff != 0) {
        return diff;
      }
    }

    if (preRelease.isEmpty && other.preRelease.isEmpty) {
      return 0;
    }
    if (preRelease.isEmpty) {
      return 1;
    }
    if (other.preRelease.isEmpty) {
      return -1;
    }

    final identifierCount = preRelease.length < other.preRelease.length
        ? preRelease.length
        : other.preRelease.length;
    for (var index = 0; index < identifierCount; index += 1) {
      final diff = _comparePreReleaseIdentifier(
        preRelease[index],
        other.preRelease[index],
      );
      if (diff != 0) {
        return diff;
      }
    }
    return preRelease.length.compareTo(other.preRelease.length);
  }

  int _comparePreReleaseIdentifier(String left, String right) {
    final leftNumber = int.tryParse(left);
    final rightNumber = int.tryParse(right);
    if (leftNumber != null && rightNumber != null) {
      return leftNumber.compareTo(rightNumber);
    }
    if (leftNumber != null) {
      return -1;
    }
    if (rightNumber != null) {
      return 1;
    }
    return left.compareTo(right);
  }
}

class ProxyRuntimeCompatibilityReport {
  final List<String> issues;

  const ProxyRuntimeCompatibilityReport({required this.issues});

  bool get isCompatible => issues.isEmpty;
  String get failureReason => issues.join('\n');
}
