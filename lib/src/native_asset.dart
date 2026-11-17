import 'dart:ffi' as ffi;

import 'package:flutter_native_build/native_library.dart';

const String proxyNativeAssetId = 'package:mitm/src/native_asset.dart';

@ffi.Native<ffi.Pointer<ffi.Char> Function()>(
  symbol: 'GetProxyRuntimeVersion',
  assetId: proxyNativeAssetId,
)
external ffi.Pointer<ffi.Char> proxyNativeAssetProbe();

NativeAssetLibrary resolvePackageNativeLibrary() => NativeAssetLibrary.resolve(
      anchor: ffi.Native.addressOf<
          ffi.NativeFunction<ffi.Pointer<ffi.Char> Function()>>(
        proxyNativeAssetProbe,
      ).cast<ffi.Void>(),
      symbol: 'GetProxyRuntimeVersion',
    );
