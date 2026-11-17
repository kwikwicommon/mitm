import 'dart:async';
import 'dart:convert';
import 'dart:ffi';

import 'package:ffi/ffi.dart';
import 'package:uni_ai_base/uni_ai_base.dart';

typedef _AiEventNative = Void Function(Pointer<Char>);

class ForceSniffAiRunBridge implements AiRunBridge {
  ForceSniffAiRunBridge(DynamicLibrary library)
      : _init =
            library.lookupFunction<Int32 Function(Int64), int Function(int)>(
          'ForceSniffAiInitRuntime',
        ),
        _start = library.lookupFunction<Int32 Function(Pointer<Char>),
            int Function(Pointer<Char>)>('ForceSniffAiStartRun'),
        _cancel = library.lookupFunction<Int32 Function(Pointer<Char>),
            int Function(Pointer<Char>)>('ForceSniffAiCancelRun'),
        _continue = library.lookupFunction<
            Int32 Function(Pointer<Char>, Pointer<Char>),
            int Function(
                Pointer<Char>, Pointer<Char>)>('ForceSniffAiContinueRun'),
        _listModels = library.lookupFunction<
            Pointer<Char> Function(Pointer<Char>),
            Pointer<Char> Function(Pointer<Char>)>('ForceSniffAiListModels'),
        _testProvider = library.lookupFunction<
            Pointer<Char> Function(Pointer<Char>),
            Pointer<Char> Function(Pointer<Char>)>('ForceSniffAiTestProvider'),
        _shutdown = library.lookupFunction<Int32 Function(), int Function()>(
          'ForceSniffAiShutdown',
        ),
        _free = library.lookupFunction<Void Function(Pointer<Char>),
            void Function(Pointer<Char>)>('FreeCString');

  final int Function(int) _init;
  final int Function(Pointer<Char>) _start;
  final int Function(Pointer<Char>) _cancel;
  final int Function(Pointer<Char>, Pointer<Char>) _continue;
  final Pointer<Char> Function(Pointer<Char>) _listModels;
  final Pointer<Char> Function(Pointer<Char>) _testProvider;
  final int Function() _shutdown;
  final void Function(Pointer<Char>) _free;
  final StreamController<AiRunEvent> _events =
      StreamController<AiRunEvent>.broadcast();
  NativeCallable<_AiEventNative>? _callback;
  bool _initialized = false;
  bool _closed = false;

  @override
  bool get isInitialized => _initialized;

  @override
  Stream<AiRunEvent> get events => _events.stream;

  @override
  Future<void> initialize() async {
    if (_initialized) return;
    if (_closed) {
      throw StateError('ForceSniff AI bridge is closed.');
    }
    final callback = NativeCallable<_AiEventNative>.listener(_onEvent);
    final status = _init(callback.nativeFunction.address);
    if (status != 0) {
      callback.close();
      throw AiRunBridgeException(
        errorCode: _statusErrorCode(status),
        message: 'Failed to initialize ForceSniff AI runtime: $status',
      );
    }
    _callback = callback;
    _initialized = true;
  }

  @override
  Future<void> startRun(AiRunRequest request) async {
    _requireInitialized();
    _callJson(_start, request.toJson());
  }

  @override
  Future<void> cancelRun(String runId) async {
    _requireInitialized();
    _callString(_cancel, runId);
  }

  @override
  Future<void> continueRun(
    String runId,
    AiApprovalDecision decision,
  ) async {
    _requireInitialized();
    final runPointer = runId.toNativeUtf8();
    final decisionPointer = jsonEncode(decision.toJson()).toNativeUtf8();
    try {
      _checkStatus(_continue(runPointer.cast(), decisionPointer.cast()));
    } finally {
      malloc.free(runPointer);
      malloc.free(decisionPointer);
    }
  }

  @override
  Future<List<AiModelInfo>> listModels(AiProviderConfig provider) async {
    final data = _callResult(_listModels, provider.toJson());
    return aiMapList(data).map(AiModelInfo.fromJson).toList(growable: false);
  }

  @override
  Future<AiProviderTestResult> testProvider(AiProviderConfig provider) async {
    final data = _callResult(_testProvider, provider.toJson());
    return AiProviderTestResult.fromJson(aiObjectMap(data));
  }

  @override
  Future<void> shutdown() async {
    if (_closed) return;
    if (_initialized) {
      _checkStatus(_shutdown());
      _initialized = false;
    }
    _callback?.close();
    _callback = null;
    _closed = true;
    await _events.close();
  }

  void _onEvent(Pointer<Char> pointer) {
    if (pointer == nullptr) return;
    try {
      final decoded = jsonDecode(pointer.cast<Utf8>().toDartString());
      if (decoded is Map && !_events.isClosed) {
        _events.add(AiRunEvent.fromJson(aiObjectMap(decoded)));
      }
    } finally {
      _free(pointer);
    }
  }

  void _callJson(
    int Function(Pointer<Char>) operation,
    Map<String, Object?> json,
  ) {
    _callString(operation, jsonEncode(json));
  }

  void _callString(int Function(Pointer<Char>) operation, String value) {
    final pointer = value.toNativeUtf8();
    try {
      _checkStatus(operation(pointer.cast()));
    } finally {
      malloc.free(pointer);
    }
  }

  Object? _callResult(
    Pointer<Char> Function(Pointer<Char>) operation,
    Map<String, Object?> json,
  ) {
    final input = jsonEncode(json).toNativeUtf8();
    Pointer<Char> output = nullptr;
    try {
      output = operation(input.cast());
      if (output == nullptr) {
        throw StateError('ForceSniff AI runtime returned no result.');
      }
      final decoded = jsonDecode(output.cast<Utf8>().toDartString());
      final envelope = aiObjectMap(decoded);
      if (envelope['ok'] != true) {
        throw AiRunBridgeException(
          errorCode: envelope['errorCode'] as String? ?? 'unknown',
          message: envelope['message'] as String? ?? '',
        );
      }
      return envelope['data'];
    } finally {
      malloc.free(input);
      if (output != nullptr) _free(output);
    }
  }

  void _requireInitialized() {
    if (!_initialized) {
      throw StateError('ForceSniff AI runtime is not initialized.');
    }
  }

  void _checkStatus(int status) {
    if (status != 0) {
      throw AiRunBridgeException(
        errorCode: _statusErrorCode(status),
        message: 'ForceSniff AI runtime call failed: $status',
      );
    }
  }

  String _statusErrorCode(int status) {
    return switch (status) {
      2 => AiRunErrorCodes.notInitialized,
      3 || 4 || 5 => AiRunErrorCodes.invalidRequest,
      _ => AiRunErrorCodes.internal,
    };
  }
}
