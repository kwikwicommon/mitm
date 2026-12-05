import 'proxy_runtime_transport.dart';

/// Leases a device-specific QUIC ingress from the running MITM engine.
class MobileTunnelBridge {
  MobileTunnelBridge(this._transport);

  final ProxyRuntimeTransport _transport;

  NativeMobileTunnelHttp3Source startHttp3Source(String deviceId) {
    if (!RegExp(r'^[A-Za-z0-9._:-]{1,128}$').hasMatch(deviceId)) {
      throw const FormatException('Invalid mobile tunnel device identity.');
    }
    final result = _transport.command(
      'proxy',
      'start_mobile_http3',
      payload: {'deviceId': deviceId},
    );
    if (result is! Map || result['id'] is! int) {
      throw const FormatException('Invalid native HTTP/3 source.');
    }
    final id = result['id'] as int;
    try {
      final address = result['address'] as String;
      final endpoint = Uri.parse('udp://$address');
      if (id <= 0 ||
          endpoint.host != '127.0.0.1' ||
          endpoint.port < 1 ||
          endpoint.port > 65535) {
        throw const FormatException('A loopback QUIC source is required.');
      }
      return NativeMobileTunnelHttp3Source._(id, address, _stop);
    } catch (_) {
      _stop(id);
      rethrow;
    }
  }

  void _stop(int id) {
    _transport.command('proxy', 'stop_mobile_http3', payload: {'id': id});
  }
}

class NativeMobileTunnelHttp3Source {
  NativeMobileTunnelHttp3Source._(this.id, this.address, this._stop);
  final int id;
  final String address;
  final void Function(int) _stop;
  bool _closed = false;

  void close() {
    if (_closed) return;
    _closed = true;
    _stop(id);
  }
}
