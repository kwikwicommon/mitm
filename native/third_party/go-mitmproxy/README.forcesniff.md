# ForceSniff 的最小上游适配

来源：`github.com/lqqyt2423/go-mitmproxy v1.8.8`，保留原始 `LICENSE`、模块声明和依赖校验；本目录仅包含本项目实际依赖的 `proxy`、`cert` 与 `internal/helper` 包及其测试。

补丁范围：`proxy.Response` 保留实际 HTTP trailers，创建响应时引用上游的 trailer map，回复客户端时先声明字段、在 Body 完成后发送字段值；存在 trailers 时移除不兼容的 Content-Length。响应复制或写入失败时抛出 `http.ErrAbortHandler`，由 HTTP 服务终止流，避免把不完整响应当作成功结束。另外，在 addon 选择流模式后启用 HTTP/1 全双工，并逐块刷新转发响应；请求端未发送 EOF 时也能收到服务端已发送的数据。另修复上游 `Connection: close` 时提前关闭下游读端的问题：延迟到响应写出后关闭，避免上游 EOF 提前取消正在等待用户恢复的响应断点。其余逻辑保持 v1.8.8 行为。

升级步骤：以目标上游版本替换上述三个包，重新应用最小差异，执行 `go test ./...` 以及父模块的 HTTP/2 trailers、HTTP/3 完整性和流中止回归；仅在上游原生保留 trailers 并通过同样测试后，移除父模块 `replace` 与本目录。不可直接修改 Go 模块缓存作为交付方式。
