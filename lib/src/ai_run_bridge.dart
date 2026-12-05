import 'dart:async';

import 'package:uni_ai_base/uni_ai_base.dart';

import 'proxy_runtime_transport.dart';

class ForceSniffAiRunBridge implements AiRunBridge {
  ForceSniffAiRunBridge(this._transport);

  final ProxyRuntimeTransport _transport;
  final StreamController<AiRunEvent> _events = StreamController.broadcast();
  final Set<String> _runs = {};
  Future<void>? _initializing;
  Future<void>? _stopping;
  Timer? _timer;
  int? _generation;
  bool _polling = false;
  bool _closed = false;

  @override
  bool get isInitialized => _generation != null && _timer != null && !_closed;

  @override
  Stream<AiRunEvent> get events => _events.stream;

  @override
  Future<void> initialize() {
    if (_closed) {
      return Future.error(StateError('ForceSniff AI bridge is closed.'));
    }
    if (isInitialized) return Future.value();
    return _initializing ??= _initialize().whenComplete(() {
      _initializing = null;
    });
  }

  Future<void> _initialize() async {
    if (_generation != null) {
      throw StateError('The ForceSniff AI event lane failed.');
    }
    final generation = _transport.openEventLane('ai');
    try {
      await _command('initialize', generation: generation);
    } catch (_) {
      _transport.closeEventLane('ai', generation);
      rethrow;
    }
    _generation = generation;
    if (_closed) return;
    _timer = Timer.periodic(const Duration(milliseconds: 12), (_) {
      if (!_polling) unawaited(_poll(generation));
    });
  }

  Future<void> _poll(int generation) async {
    _polling = true;
    try {
      final batch = await _transport.drainEvents('ai', generation, limit: 32);
      if (_closed ||
          _generation != generation ||
          batch.generation != generation) {
        return;
      }
      for (final raw in batch.events) {
        final event = AiRunEvent.fromJson(aiObjectMap(raw));
        if (!_runs.contains(event.runId)) continue;
        if (event.isTerminal) _runs.remove(event.runId);
        _events.add(event);
      }
    } catch (_) {
      if (!_closed && _generation == generation) {
        _timer?.cancel();
        _timer = null;
        for (final run in _runs) {
          _events.add(
            AiRunEvent(
              type: AiRunEventType.runFailed,
              runId: run,
              errorCode: AiRunErrorCodes.internal,
              message: 'The native AI event channel became unavailable.',
            ),
          );
        }
        _runs.clear();
        unawaited(_stopGeneration(generation).catchError((Object _) {}));
      }
    } finally {
      _polling = false;
    }
  }

  @override
  Future<void> startRun(AiRunRequest request) async {
    final generation = _requireGeneration();
    if (!_runs.add(request.runId)) {
      throw const AiRunBridgeException(
        errorCode: AiRunErrorCodes.invalidRequest,
        message: 'That AI run is already active.',
      );
    }
    try {
      await _command(
        'start_run',
        payload: {'request': request.toJson()},
        generation: generation,
      );
    } catch (_) {
      _runs.remove(request.runId);
      rethrow;
    }
  }

  @override
  Future<void> cancelRun(String runId) async {
    await _command(
      'cancel_run',
      payload: {'runId': runId},
      generation: _requireGeneration(),
    );
  }

  @override
  Future<void> continueRun(String runId, AiApprovalDecision decision) async {
    await _command(
      'continue_run',
      payload: {'runId': runId, 'decision': decision.toJson()},
      generation: _requireGeneration(),
    );
  }

  @override
  Future<List<AiModelInfo>> listModels(AiProviderConfig provider) async {
    final result = await _command(
      'list_models',
      payload: {'provider': provider.toJson()},
    );
    return aiMapList(result).map(AiModelInfo.fromJson).toList(growable: false);
  }

  @override
  Future<AiProviderTestResult> testProvider(AiProviderConfig provider) async {
    final result = await _command(
      'test_provider',
      payload: {'provider': provider.toJson()},
    );
    return AiProviderTestResult.fromJson(aiObjectMap(result));
  }

  @override
  Future<void> shutdown() async {
    if (_closed) return;
    _closed = true;
    _timer?.cancel();
    _timer = null;
    try {
      try {
        await _initializing;
      } catch (_) {
        // The startup caller receives that failure.
      }
      final generation = _generation;
      if (generation == null) return;
      await _stopGeneration(generation);
    } finally {
      _generation = null;
      _runs.clear();
      await _events.close();
    }
  }

  Future<void> _stopGeneration(int generation) {
    return _stopping ??= _stopNativeRuns(generation).whenComplete(() {
      if (_generation == generation) _generation = null;
      _stopping = null;
    });
  }

  Future<void> _stopNativeRuns(int generation) async {
    try {
      await _command('shutdown', generation: generation);
    } finally {
      _transport.closeEventLane('ai', generation);
    }
  }

  Future<Object?> _command(
    String operation, {
    Object? payload,
    int? generation,
  }) async {
    try {
      return await _transport.commandAsync(
        'ai',
        operation,
        payload: payload,
        generation: generation,
      );
    } on ProxyRuntimeCommandException catch (error) {
      throw AiRunBridgeException(errorCode: error.code, message: error.message);
    }
  }

  int _requireGeneration() {
    if (!isInitialized) {
      throw const AiRunBridgeException(
        errorCode: AiRunErrorCodes.notInitialized,
        message: 'ForceSniff AI runtime is not initialized.',
      );
    }
    return _generation!;
  }
}
