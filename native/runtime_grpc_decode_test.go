package main

import "testing"

func TestDecodeGRPCFramesAndHeuristicProtobuf(t *testing.T) {
	body := []byte{0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x01}
	frames := DecodeGRPCFrames(body)
	if len(frames) != 1 {
		t.Fatalf("frames = %d", len(frames))
	}
	frame := frames[0]
	if frame.Compressed || frame.DeclaredLength != 2 || frame.Truncated {
		t.Fatalf("%+v", frame)
	}
	if len(frame.ProtobufFields) != 1 {
		t.Fatalf("fields %+v", frame.ProtobufFields)
	}
	field := frame.ProtobufFields[0]
	if field.FieldNumber != 1 || field.WireType != 0 || field.Value != "1" {
		t.Fatalf("%+v", field)
	}

	truncated := []byte{0x00, 0x00, 0x00, 0x00, 0x04, 0x08}
	frames = DecodeGRPCFrames(truncated)
	if len(frames) != 1 || !frames[0].Truncated || frames[0].DecodeError == "" {
		t.Fatalf("%+v", frames)
	}
}
