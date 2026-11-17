# mitm

ForceNet 共用的 **HTTP/HTTPS MITM 代理** 库。Dart 通过 FFI 启动本地代理、安装证书、接收请求/响应回调，并下发规则、断点、WebSocket/SSE、限速和 DNS 覆盖。原生实现是 Go（`go-mitmproxy`）编成的 `libproxy`。

这是独立库，和 TUN 透明抓包 `~/kwikwicommon/tune` 分开。ForceSniff 等应用把系统代理指到本库监听的端口，作为主要抓包方式。数据包旁路捕获仍由各应用内嵌的 `forcenet_capture_plugin` 提供。

```yaml
dependencies:
  mitm:
    path: ../../../kwikwicommon/mitm
```

```dart
import 'package:mitm/mitm.dart';

await ProxyPlugin.startProxy(8880);
```

Dart 工作台、证书信任 UI 和系统代理开关留在各应用中。

## macOS 原生构建

Go 运行库只由 `hook/build.dart` 构建。hook 按 Flutter 请求的目标架构处理：应用的 Xcode Debug 配置为 ARM64 时只处理 ARM64；Release 为 ARM64 + x86_64 时，由 Flutter 分别构建两种架构并合并为 universal。

预编译缓存读取 `prebuild/macos/`。hook 会校验架构，跳过不匹配的缓存。`hook/native-build.local.toml` 里 `incremental = false` 或不存在该文件时，缺失缓存会报错，不会从源码编译。设为 `true` 后才允许源码构建，并在编译成功后把归档写回 `prebuild/macos/`。

QuickJS 不属于这个库。它的源码、构建脚本和 `prebuild/macos/libforcesniff_quickjs.dylib.zip` 在 `script_engine` 包里。


## 统一构建配置

构建入口为 `hook/build.dart`，参数集中在 `hook/native-build.toml`。配置中的路径以当前 Flutter package 根目录为基准；`[inputs].directories/files` 以原生源码目录为基准。

本机使用 `pubspec_overrides.yaml` 指向 `kwikwicommon/flutter_native_build` 开发目录；公共库新版本发布前，其他机器也需要获取对应实现并设置本地覆盖。

`hook/native-build.local.toml` 是已忽略、不提交 Git 的本地开关：

```toml
incremental = false
```

- `false` 或文件不存在：只使用预编译库，缺失时明确报错。
- `true`：允许源码增量构建；输入和产物未变时复用缓存。
- Flutter Debug/Release 均使用 release 原生代码，默认只处理 Flutter 请求的架构。
- macOS Go 产物写入 `prebuild/macos/`。

修改开关后，在应用根目录执行 `flutter run -d macos`。原生代码变更需重新启动应用，Dart hot reload 不会重新加载动态库。

## 原生资产加载约定

运行时通过 `@Native` 的 asset ID 获取符号地址，再由 `flutter_native_build/native_library.dart` 定位符号所属模块，将其句柄交给现有 FFI 绑定。默认路径不再猜测库文件名、工作目录或全局同名符号。显式测试或工具路径覆盖只在调用方主动指定时生效。构建输入及预编译 ZIP 不应加入普通 `flutter.assets`；动态库由 hook 注册为 code assets，并由 Flutter 打包。

公共构建库要求 `flutter_native_build >=0.2.0`，包含新的运行时解析 API。使用 Git 依赖前需同步公共库版本；本地开发可继续使用现有路径覆盖。
