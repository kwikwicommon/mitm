package main

// The bridge retains at most this many in-flight event payloads and goroutines.
var dartCallbackSlots = make(chan struct{}, 256)
