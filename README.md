# mitm

ForceNet 共用的 HTTP 和 HTTPS 代理引擎。Go 包负责连接、抓包事件和网络规则。Dart 的 `ProxyPlugin` 通过 `ProxyRuntimeTransport` 调用宿主运行时，保留代理、抓包、断点和流操作的领域接口。

ForceSniff 在主应用启动时接入 `forcesniff_native` 的命令和事件通道。需要为其他应用接入代理时，在该应用的原生包链接 Go 引擎并安装相应的 Dart 传输实现。这个包的依赖图只提供源代码及调用契约，应用负责构建与注册原生资产。

代理事件由宿主按控制、断点和抓包通道分批交付。重新绑定事件游标后，Dart 会忽略旧游标的迟到响应。证书信任、系统代理和运行状态的界面由应用管理。
