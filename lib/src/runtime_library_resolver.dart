import 'native_asset.dart';

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'runtime_models.dart';

typedef ProxyRuntimeLibraryPathResolver = List<String> Function();

class ProxyRuntimeLibraryResolution {
  final ProxyPluginAvailability availability;
  final DynamicLibrary? library;

  const ProxyRuntimeLibraryResolution({
    required this.availability,
    required this.library,
  });
}

class ProxyRuntimeCompatibility {
  static const int currentManifestVersion = 1;
  static const String minimumRuntimeVersion = '1.3.0';
  static const int currentAbiVersion = 4;
  static const int minimumAbiVersion = 4;
  static const String manifestSymbol = 'GetRuntimeManifestJSON';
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
    manifestSymbol,
    'SetCallback',
    'ClearCallback',
    'SetCertificate',
    'ResumeRequestC',
    'SetRequestInterceptionEnabledC',
    'StartProxy',
    'SetProxyListenPolicy',
    'GetNextRequest',
    'GetNextResponse',
    'FreeCString',
    'StopProxy',
    'SetSSLBypassList',
    'SetUpstreamProxyURL',
    'SetUpstreamProxyBypassList',
    'SetWebSocketFrameRulesJSON',
    'SetSSERewriteRulesJSON',
    'SendWebSocketMessageC',
    'SetThrottleConfigJSON',
    'SetDNSOverridesJSON',
    'SetReverseProxyRulesJSON',
    'SetPortForwardRulesJSON',
    'SetClientCertificateRulesJSON',
    'InspectNetworkRoutingRulesJSON',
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

class ProxyRuntimeLibraryResolver {
  const ProxyRuntimeLibraryResolver({
    bool? isSupportedDesktopPlatform,
    ProxyRuntimeLibraryPathResolver? libraryCandidates,
  }) : _isSupportedDesktopPlatformOverride = isSupportedDesktopPlatform,
       _libraryCandidatesOverride = libraryCandidates;

  final bool? _isSupportedDesktopPlatformOverride;
  final ProxyRuntimeLibraryPathResolver? _libraryCandidatesOverride;

  ProxyRuntimeLibraryResolution resolve() {
    if (!_isSupportedDesktopPlatform) {
      return const ProxyRuntimeLibraryResolution(
        availability: ProxyPluginAvailability(
          supportsCurrentPlatform: false,
          canLoadNativeLibrary: false,
          failureKind: ProxyRuntimeLoadFailureKind.unsupportedPlatform,
          failureReason: 'Proxy runtime is supported on macOS, Windows, and Linux desktop only.',
        ),
        library: null,
      );
    }

    if (_libraryCandidatesOverride == null) {
      try {
        final resolved = resolvePackageNativeLibrary();
        final library = resolved.library;
        final manifest = _loadRuntimeManifest(library);
        _validateRequiredSymbols(library, manifest);
        return ProxyRuntimeLibraryResolution(
          availability: ProxyPluginAvailability(
            supportsCurrentPlatform: true,
            canLoadNativeLibrary: true,
            loadedLibraryPath: resolved.path,
            attemptedLibraryPaths: const <String>[proxyNativeAssetId],
            nativeManifest: manifest,
          ),
          library: library,
        );
      } catch (error) {
        final failure = _failureFromError(proxyNativeAssetId, error);
        return ProxyRuntimeLibraryResolution(
          availability: ProxyPluginAvailability(
            supportsCurrentPlatform: true,
            canLoadNativeLibrary: false,
            failureKind: failure.kind,
            failureReason: failure.toDisplayString(),
            attemptedLibraryPaths: const <String>[proxyNativeAssetId],
          ),
          library: null,
        );
      }
    }

    final candidates = _libraryCandidates();
    final failures = <_RuntimeResolutionFailure>[];
    if (candidates.isEmpty) {
      return const ProxyRuntimeLibraryResolution(
        availability: ProxyPluginAvailability(
          supportsCurrentPlatform: true,
          canLoadNativeLibrary: false,
          failureKind: ProxyRuntimeLoadFailureKind.loadFailed,
          failureReason: 'No native runtime library candidates were available for this platform.',
        ),
        library: null,
      );
    }

    for (final candidate in candidates) {
      if (_isFileCandidate(candidate) && !File(candidate).existsSync()) {
        failures.add(
          _RuntimeResolutionFailure(
            kind: ProxyRuntimeLoadFailureKind.pathMissing,
            candidate: candidate,
            message: 'Native runtime library does not exist.',
          ),
        );
        continue;
      }

      try {
        final library = DynamicLibrary.open(candidate);
        final manifest = _loadRuntimeManifest(library);
        _validateRequiredSymbols(library, manifest);
        return ProxyRuntimeLibraryResolution(
          availability: ProxyPluginAvailability(
            supportsCurrentPlatform: true,
            canLoadNativeLibrary: true,
            loadedLibraryPath: candidate,
            attemptedLibraryPaths: candidates,
            nativeManifest: manifest,
          ),
          library: library,
        );
      } catch (error) {
        failures.add(_failureFromError(candidate, error));
      }
    }

    final primaryFailure = _primaryFailure(failures);
    return ProxyRuntimeLibraryResolution(
      availability: ProxyPluginAvailability(
        supportsCurrentPlatform: true,
        canLoadNativeLibrary: false,
        failureKind:
            primaryFailure?.kind ?? ProxyRuntimeLoadFailureKind.loadFailed,
        failureReason: failures.isEmpty
            ? 'No native runtime library candidates were available for this platform.'
            : failures.map((failure) => failure.toDisplayString()).join('\n'),
        attemptedLibraryPaths: candidates,
      ),
      library: null,
    );
  }

  void _validateRequiredSymbols(
    DynamicLibrary library,
    ProxyRuntimeNativeManifest manifest,
  ) {
    _lookupRequiredSymbols(library);
    final report = ProxyRuntimeCompatibility.validate(
      hasSymbol: (symbolName) {
        try {
          library.lookup<NativeFunction<Void Function()>>(symbolName);
          return true;
        } catch (_) {
          // Older prebuild dylibs omit this export. Keep the library loadable
          // and let the lazy setter report the missing symbol when used.
          return symbolName == 'SetUpstreamProxyBypassList';
        }
      },
      manifestVersion: manifest.manifestVersion,
      abiVersion: manifest.abi,
      runtimeVersion: manifest.version,
      features: manifest.features,
      featureVersions: manifest.featureVersions,
      bodyLimits: manifest.bodyLimits,
    );
    if (!report.isCompatible) {
      throw _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.manifestIncompatible,
        report.failureReason,
      );
    }
  }

  void _lookupRequiredSymbols(DynamicLibrary library) {
    try {
      library.lookup<NativeFunction<Pointer<Char> Function()>>(
        ProxyRuntimeCompatibility.manifestSymbol,
      );
      library.lookup<NativeFunction<Void Function(LongLong)>>('SetCallback');
      library.lookup<NativeFunction<Void Function()>>('ClearCallback');
      library
          .lookup<NativeFunction<Int Function(Pointer<Char>, Pointer<Char>)>>(
            'SetCertificate',
          );
      library.lookup<NativeFunction<Void Function(LongLong, Pointer<Char>)>>(
        'ResumeRequestC',
      );
      library.lookup<NativeFunction<Void Function(Int)>>(
        'SetRequestInterceptionEnabledC',
      );
      library.lookup<NativeFunction<Int Function(Int)>>('StartProxy');
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetProxyListenPolicy',
      );
      library.lookup<NativeFunction<Pointer<Char> Function()>>(
        'GetNextRequest',
      );
      library.lookup<NativeFunction<Pointer<Char> Function()>>(
        'GetNextResponse',
      );
      library.lookup<NativeFunction<Void Function(Pointer<Char>)>>(
        'FreeCString',
      );
      library.lookup<NativeFunction<Void Function()>>('StopProxy');
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetSSLBypassList',
      );
      library.lookup<NativeFunction<Void Function(Pointer<Char>)>>(
        'SetUpstreamProxyURL',
      );
      _lookupUpstreamProxyBypassList(library);
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetWebSocketFrameRulesJSON',
      );
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetSSERewriteRulesJSON',
      );
      library.lookup<
        NativeFunction<
          Int Function(LongLong, Pointer<Char>, Int, Pointer<Char>)
        >
      >('SendWebSocketMessageC');
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetThrottleConfigJSON',
      );
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetDNSOverridesJSON',
      );
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetReverseProxyRulesJSON',
      );
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetPortForwardRulesJSON',
      );
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetClientCertificateRulesJSON',
      );
    } catch (error) {
      throw _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.symbolMissing,
        'Native runtime symbol lookup failed: $error',
      );
    }
  }

  void _lookupUpstreamProxyBypassList(DynamicLibrary library) {
    try {
      library.lookup<NativeFunction<Int Function(Pointer<Char>)>>(
        'SetUpstreamProxyBypassList',
      );
    } catch (error) {
      // Older prebuild libraries omit this export. The Dart binding is lazy.
    }
  }

  ProxyRuntimeNativeManifest _loadRuntimeManifest(DynamicLibrary library) {
    late final Pointer<NativeFunction<Pointer<Char> Function()>>
    getManifestPointer;
    late final Pointer<NativeFunction<Void Function(Pointer<Char>)>>
    freeCStringPointer;
    try {
      getManifestPointer = library
          .lookup<NativeFunction<Pointer<Char> Function()>>(
            ProxyRuntimeCompatibility.manifestSymbol,
          );
      freeCStringPointer = library
          .lookup<NativeFunction<Void Function(Pointer<Char>)>>('FreeCString');
    } catch (error) {
      throw _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.symbolMissing,
        'Native runtime bootstrap symbol lookup failed: $error',
      );
    }

    final getManifest = getManifestPointer
        .asFunction<Pointer<Char> Function()>();
    final freeCString = freeCStringPointer
        .asFunction<void Function(Pointer<Char>)>();
    final manifestPointer = getManifest();
    if (manifestPointer == nullptr) {
      throw const _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.manifestIncompatible,
        'Native runtime manifest is unavailable.',
      );
    }

    try {
      final manifestJson = manifestPointer.cast<Utf8>().toDartString();
      final decoded = jsonDecode(manifestJson);
      if (decoded is! Map) {
        throw const FormatException(
          'Native runtime manifest must be a JSON object.',
        );
      }
      return ProxyRuntimeNativeManifest.fromJson(
        Map<String, dynamic>.from(decoded),
      );
    } on FormatException catch (error) {
      throw _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.manifestIncompatible,
        'Native runtime manifest is invalid: $error',
      );
    } on TypeError catch (error) {
      throw _RuntimeResolutionException(
        ProxyRuntimeLoadFailureKind.manifestIncompatible,
        'Native runtime manifest has an incompatible schema: $error',
      );
    } finally {
      freeCString(manifestPointer);
    }
  }

  bool get _isSupportedDesktopPlatform =>
      _isSupportedDesktopPlatformOverride ??
      (Platform.isMacOS || Platform.isWindows || Platform.isLinux);

  static String windowsRuntimeArchForAbi(Abi abi) {
    return switch (abi) {
      Abi.windowsX64 => 'x64',
      Abi.windowsArm64 => 'arm64',
      _ => 'unsupported',
    };
  }

  static List<String> windowsLibraryCandidates({
    required String executableDirectory,
    required String currentDirectory,
    required String architecture,
  }) {
    final pluginWindowsDirectory = _joinForPlatform(
      _joinForPlatform(
        _joinForPlatform(currentDirectory, 'packages', isWindows: true),
        'mitm',
        isWindows: true,
      ),
      'windows',
      isWindows: true,
    );
    return <String>[
      _joinForPlatform(executableDirectory, 'libproxy.dll', isWindows: true),
      _joinForPlatform(executableDirectory, 'proxy.dll', isWindows: true),
      _joinForPlatform(
        pluginWindowsDirectory,
        'bin\\$architecture\\libproxy.dll',
        isWindows: true,
      ),
      _joinForPlatform(pluginWindowsDirectory, 'libproxy.dll', isWindows: true),
      'libproxy.dll',
      'proxy.dll',
    ];
  }

  List<String> _libraryCandidates() =>
      _dedupe(_libraryCandidatesOverride?.call() ?? const <String>[]);

  List<String> _dedupe(List<String> values) {
    final seen = <String>{};
    final result = <String>[];
    for (final value in values) {
      final candidate = value.trim();
      if (candidate.isEmpty || !seen.add(candidate)) {
        continue;
      }
      result.add(candidate);
    }
    return result.toList(growable: false);
  }

  static String _joinForPlatform(
    String left,
    String right, {
    required bool isWindows,
  }) {
    final separator = isWindows ? '\\' : '/';
    if (left.endsWith('/') || left.endsWith('\\')) {
      return '$left$right';
    }
    return '$left$separator$right';
  }

  bool _isFileCandidate(String candidate) {
    if (candidate.startsWith('@rpath/')) {
      return false;
    }
    return candidate.contains('/') ||
        candidate.contains('\\') ||
        candidate.startsWith('.') ||
        File(candidate).isAbsolute;
  }

  _RuntimeResolutionFailure _failureFromError(String candidate, Object error) {
    if (error is _RuntimeResolutionException) {
      return _RuntimeResolutionFailure(
        kind: error.kind,
        candidate: candidate,
        message: error.message,
      );
    }

    final message = error.toString();
    return _RuntimeResolutionFailure(
      kind: _looksLikeArchitectureMismatch(message)
          ? ProxyRuntimeLoadFailureKind.architectureMismatch
          : ProxyRuntimeLoadFailureKind.loadFailed,
      candidate: candidate,
      message: message,
    );
  }

  bool _looksLikeArchitectureMismatch(String message) {
    final lower = message.toLowerCase();
    return lower.contains('not a valid win32 application') ||
        lower.contains('bad cpu type') ||
        lower.contains('wrong architecture') ||
        lower.contains('incompatible architecture') ||
        lower.contains('mach-o file, but is an incompatible architecture') ||
        lower.contains('wrong elf class');
  }

  _RuntimeResolutionFailure? _primaryFailure(
    List<_RuntimeResolutionFailure> failures,
  ) {
    if (failures.isEmpty) {
      return null;
    }
    const priority = <ProxyRuntimeLoadFailureKind, int>{
      ProxyRuntimeLoadFailureKind.symbolMissing: 0,
      ProxyRuntimeLoadFailureKind.manifestIncompatible: 1,
      ProxyRuntimeLoadFailureKind.architectureMismatch: 2,
      ProxyRuntimeLoadFailureKind.loadFailed: 3,
      ProxyRuntimeLoadFailureKind.pathMissing: 4,
      ProxyRuntimeLoadFailureKind.unsupportedPlatform: 5,
    };
    final sorted = failures.toList()
      ..sort(
        (left, right) =>
            (priority[left.kind] ?? 99).compareTo(priority[right.kind] ?? 99),
      );
    return sorted.first;
  }
}

class _RuntimeResolutionException implements Exception {
  final ProxyRuntimeLoadFailureKind kind;
  final String message;

  const _RuntimeResolutionException(this.kind, this.message);

  @override
  String toString() => message;
}

class _RuntimeResolutionFailure {
  final ProxyRuntimeLoadFailureKind kind;
  final String candidate;
  final String message;

  const _RuntimeResolutionFailure({
    required this.kind,
    required this.candidate,
    required this.message,
  });

  String toDisplayString() {
    return '$candidate [${kind.name}]: $message';
  }
}
