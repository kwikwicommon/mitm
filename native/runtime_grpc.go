package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type GRPCMessageData struct {
	MessageID      int64               `json:"messageId"`
	RequestID      int64               `json:"requestId"`
	Timestamp      time.Time           `json:"timestamp"`
	Direction      string              `json:"direction"`
	Index          int                 `json:"index"`
	Compressed     bool                `json:"compressed"`
	DeclaredLength int64               `json:"declaredLength"`
	PayloadBase64  string              `json:"payloadBase64,omitempty"`
	Size           int                 `json:"size"`
	Service        string              `json:"service,omitempty"`
	Method         string              `json:"method,omitempty"`
	Truncated      bool                `json:"truncated,omitempty"`
	DecodeError    string              `json:"decodeError,omitempty"`
	ProtobufFields []protobufFieldHint `json:"protobufFields,omitempty"`
}

type protobufFieldHint struct {
	FieldNumber int    `json:"fieldNumber"`
	WireType    int    `json:"wireType"`
	Value       string `json:"value,omitempty"`
}

type decodedGRPCFrame struct {
	Compressed     bool
	DeclaredLength int64
	Payload        []byte
	Truncated      bool
	DecodeError    string
	ProtobufFields []protobufFieldHint
}

type GRPCMetadataData struct {
	MessageID  int64             `json:"messageId"`
	RequestID  int64             `json:"requestId"`
	Timestamp  time.Time         `json:"timestamp"`
	Direction  string            `json:"direction"`
	Metadata   map[string]string `json:"metadata"`
	Service    string            `json:"service,omitempty"`
	Method     string            `json:"method,omitempty"`
	StatusCode int               `json:"statusCode,omitempty"`
	GRPCStatus string            `json:"grpcStatus,omitempty"`
}

func emitGRPCRequestStreamEvents(requestID int64, header http.Header, path string, body []byte) {
	if requestID == 0 || !hasDartCallback() || !isGRPCHeader(header) {
		return
	}
	service, method := parseGRPCPath(path)
	emitGRPCMetadata(requestID, webSocketDirectionClientToServer, header, 0, service, method, false)
	body = normalizeGRPCMessageBody(header, body)
	emitGRPCMessages(requestID, webSocketDirectionClientToServer, body, service, method)
}

func emitGRPCResponseStreamEvents(requestID int64, statusCode int, header http.Header, body []byte) {
	if requestID == 0 || !hasDartCallback() || !isGRPCHeader(header) {
		return
	}
	service := ""
	method := ""
	emitGRPCMetadata(requestID, webSocketDirectionServerToClient, header, statusCode, service, method, false)
	body = normalizeGRPCMessageBody(header, body)
	emitGRPCMessages(requestID, webSocketDirectionServerToClient, body, service, method)
	if header.Get("grpc-status") != "" || header.Get("grpc-message") != "" {
		emitGRPCMetadata(requestID, "trailer", header, statusCode, service, method, true)
	}
}

func emitGRPCMessages(requestID int64, direction string, body []byte, service string, method string) {
	frames := DecodeGRPCFrames(body)
	for index, frame := range frames {
		messageID := nextNativeStreamMessageID()
		payloadBase64, previewTruncated := encodeGRPCPayloadPreview(frame.Payload)
		truncated := frame.Truncated || previewTruncated
		decodeError := frame.DecodeError
		if decodeError == "" {
			decodeError = grpcDecodeHint(frame.Compressed, previewTruncated)
		}
		emitGRPCMessageData(GRPCMessageData{
			MessageID:      messageID,
			RequestID:      requestID,
			Timestamp:      time.Now(),
			Direction:      direction,
			Index:          index + 1,
			Compressed:     frame.Compressed,
			DeclaredLength: frame.DeclaredLength,
			PayloadBase64:  payloadBase64,
			Size:           len(frame.Payload),
			Service:        service,
			Method:         method,
			Truncated:      truncated,
			DecodeError:    decodeError,
			ProtobufFields: frame.ProtobufFields,
		})
	}
}

// DecodeGRPCFrames splits a gRPC body on the 5-byte prefix and, for
// uncompressed messages, records a heuristic protobuf field walk.
func DecodeGRPCFrames(body []byte) []decodedGRPCFrame {
	if len(body) == 0 {
		return nil
	}
	frames := make([]decodedGRPCFrame, 0, 1)
	offset := 0
	for offset < len(body) {
		if offset+5 > len(body) {
			frames = append(frames, decodedGRPCFrame{
				DeclaredLength: int64(len(body) - offset),
				Payload:        append([]byte(nil), body[offset:]...),
				Truncated:      true,
				DecodeError:    "Incomplete gRPC message header.",
			})
			return frames
		}
		compressed := body[offset] != 0
		declaredLength := int64(binary.BigEndian.Uint32(body[offset+1 : offset+5]))
		payloadStart := offset + 5
		payloadEnd := int64(payloadStart) + declaredLength
		if payloadEnd > int64(len(body)) {
			frames = append(frames, decodedGRPCFrame{
				Compressed:     compressed,
				DeclaredLength: declaredLength,
				Payload:        append([]byte(nil), body[payloadStart:]...),
				Truncated:      true,
				DecodeError:    "gRPC message payload is truncated.",
			})
			return frames
		}
		payload := append([]byte(nil), body[payloadStart:int(payloadEnd)]...)
		frame := decodedGRPCFrame{
			Compressed:     compressed,
			DeclaredLength: declaredLength,
			Payload:        payload,
		}
		if !compressed {
			fields, hint := heuristicProtobufFields(payload)
			frame.ProtobufFields = fields
			if hint != "" && frame.DecodeError == "" {
				frame.DecodeError = hint
			}
		}
		frames = append(frames, frame)
		offset = int(payloadEnd)
	}
	return frames
}

func heuristicProtobufFields(payload []byte) ([]protobufFieldHint, string) {
	if len(payload) == 0 {
		return nil, ""
	}
	fields := make([]protobufFieldHint, 0, 4)
	offset := 0
	for offset < len(payload) && len(fields) < 64 {
		key, next, ok := readProtobufVarint(payload, offset)
		if !ok {
			return fields, "protobuf field key is truncated"
		}
		fieldNumber := int(key >> 3)
		wireType := int(key & 0x7)
		if fieldNumber <= 0 {
			return fields, "protobuf field number is invalid"
		}
		offset = next
		hint := protobufFieldHint{FieldNumber: fieldNumber, WireType: wireType}
		switch wireType {
		case 0:
			value, next, ok := readProtobufVarint(payload, offset)
			if !ok {
				return fields, "protobuf varint is truncated"
			}
			hint.Value = strconv.FormatUint(value, 10)
			offset = next
		case 1:
			if offset+8 > len(payload) {
				return fields, "protobuf 64-bit field is truncated"
			}
			hint.Value = hexPrefix(payload[offset : offset+8])
			offset += 8
		case 2:
			length, next, ok := readProtobufVarint(payload, offset)
			if !ok {
				return fields, "protobuf length is truncated"
			}
			offset = next
			end := offset + int(length)
			if length > uint64(len(payload)) || end > len(payload) {
				return fields, "protobuf length-delimited field is truncated"
			}
			hint.Value = protobufBytesPreview(payload[offset:end])
			offset = end
		case 5:
			if offset+4 > len(payload) {
				return fields, "protobuf 32-bit field is truncated"
			}
			hint.Value = hexPrefix(payload[offset : offset+4])
			offset += 4
		default:
			hint.Value = "unsupported wire type"
			fields = append(fields, hint)
			return fields, "protobuf group or unknown wire type"
		}
		fields = append(fields, hint)
	}
	return fields, ""
}

func readProtobufVarint(payload []byte, offset int) (uint64, int, bool) {
	var value uint64
	for shift := 0; shift < 64; shift += 7 {
		if offset >= len(payload) {
			return 0, offset, false
		}
		b := payload[offset]
		offset++
		value |= uint64(b&0x7F) << shift
		if b&0x80 == 0 {
			return value, offset, true
		}
	}
	return 0, offset, false
}

func protobufBytesPreview(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	printable := true
	for _, b := range payload {
		if b < 0x20 || b > 0x7e {
			printable = false
			break
		}
	}
	if printable {
		return string(payload)
	}
	return hexPrefix(payload)
}

func hexPrefix(payload []byte) string {
	const hexDigits = "0123456789abcdef"
	limit := len(payload)
	if limit > 24 {
		limit = 24
	}
	out := make([]byte, 2+limit*2)
	out[0] = '0'
	out[1] = 'x'
	for i := 0; i < limit; i++ {
		out[2+i*2] = hexDigits[payload[i]>>4]
		out[3+i*2] = hexDigits[payload[i]&0x0F]
	}
	if limit < len(payload) {
		return string(out) + "…"
	}
	return string(out)
}

func emitGRPCMessageData(data GRPCMessageData) {
	if !hasDartCallback() {
		return
	}
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return
	}
	dispatchDartCallback(data.MessageID, "grpc_message", string(jsonBytes))
}

func encodeGRPCPayloadPreview(payload []byte) (string, bool) {
	if len(payload) == 0 {
		return "", false
	}
	preview := payload
	truncated := false
	if len(preview) > maxCapturedBodyPreviewBytes {
		preview = preview[:maxCapturedBodyPreviewBytes]
		truncated = true
	}
	return base64.StdEncoding.EncodeToString(preview), truncated
}

func emitGRPCMetadata(
	requestID int64,
	direction string,
	header http.Header,
	statusCode int,
	service string,
	method string,
	trailer bool,
) {
	if !hasDartCallback() {
		return
	}
	metadata := collectGRPCMetadata(header)
	if trailer {
		for _, name := range []string{"grpc-status", "grpc-message", "grpc-status-details-bin"} {
			if values := header.Values(name); len(values) > 0 {
				metadata[name] = strings.Join(values, ", ")
			}
		}
	}
	if len(metadata) == 0 && !trailer {
		return
	}
	messageID := nextNativeStreamMessageID()
	data := GRPCMetadataData{
		MessageID:  messageID,
		RequestID:  requestID,
		Timestamp:  time.Now(),
		Direction:  direction,
		Metadata:   metadata,
		Service:    service,
		Method:     method,
		StatusCode: statusCode,
		GRPCStatus: header.Get("grpc-status"),
	}
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return
	}
	messageType := "grpc_metadata"
	if trailer {
		messageType = "grpc_trailer"
	}
	dispatchDartCallback(messageID, messageType, string(jsonBytes))
}

func collectGRPCMetadata(header http.Header) map[string]string {
	metadata := make(map[string]string)
	for name, values := range header {
		normalized := strings.ToLower(name)
		if !isGRPCMetadataHeader(normalized) {
			continue
		}
		metadata[name] = strings.Join(values, ", ")
	}
	return metadata
}

func isGRPCHeader(header http.Header) bool {
	contentType := strings.ToLower(header.Get("Content-Type"))
	return strings.HasPrefix(contentType, "application/grpc") || strings.Contains(contentType, "grpc-web")
}

func normalizeGRPCMessageBody(header http.Header, body []byte) []byte {
	if !isGRPCWebTextHeader(header) || len(body) == 0 {
		return body
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	n, err := base64.StdEncoding.Decode(decoded, compactGRPCWebTextBody(body))
	if err != nil {
		return body
	}
	return decoded[:n]
}

func isGRPCWebTextHeader(header http.Header) bool {
	contentType := strings.ToLower(header.Get("Content-Type"))
	return strings.Contains(contentType, "grpc-web-text")
}

func compactGRPCWebTextBody(body []byte) []byte {
	compacted := make([]byte, 0, len(body))
	for _, value := range body {
		switch value {
		case '\r', '\n', '\t', ' ':
			continue
		default:
			compacted = append(compacted, value)
		}
	}
	return compacted
}

func isGRPCMetadataHeader(name string) bool {
	if strings.HasPrefix(name, ":") {
		return false
	}
	switch name {
	case "accept", "accept-encoding", "connection", "content-encoding", "content-length",
		"content-type", "date", "grpc-message", "grpc-status", "grpc-status-details-bin",
		"host", "keep-alive", "te", "trailer",
		"transfer-encoding", "user-agent":
		return false
	default:
		return true
	}
}

func parseGRPCPath(path string) (string, string) {
	trimmed := strings.Trim(path, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return "", ""
	}
	return parts[0], parts[1]
}

func grpcDecodeHint(compressed bool, truncated bool) string {
	if truncated {
		return "gRPC message payload preview is truncated."
	}
	if compressed {
		return "Compressed gRPC messages require decompression before Protobuf decoding."
	}
	return ""
}
