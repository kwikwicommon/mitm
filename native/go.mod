module github.com/kwikwicommon/mitm/native

go 1.25.0

require (
	github.com/golang/groupcache v0.0.0-20210331224755-41bb18bfe9da
	github.com/gorilla/websocket v1.5.3
	github.com/lqqyt2423/go-mitmproxy v1.8.8
	github.com/quic-go/quic-go v0.58.1
	github.com/satori/go.uuid v1.2.0
	golang.org/x/net v0.57.0
	golang.org/x/sys v0.47.0
	google.golang.org/grpc v1.84.0
	kwikwi/kwikwi_http_core_go v0.0.0
)

require (
	github.com/andybalholm/brotli v1.0.4 // indirect
	github.com/klauspost/compress v1.17.8 // indirect
	github.com/kr/text v0.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/sirupsen/logrus v1.9.3 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260706201446-f0a921348800 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	software.sslmate.com/src/go-pkcs12 v0.6.0 // indirect
)

replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy

replace kwikwi/kwikwi_http_core_go => ../../uni_http_core_go
