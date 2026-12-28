// SPDX-License-Identifier: GPL-2.0-only

package answertest

import (
	"sync"
	"testing"
	"time"
)

// Heap stops what it measures when that grows past its limit.
func TestHeapStops(t *testing.T) {
	stopped := make(chan bool)
	var held []byte
	grown := Heap(8<<20, func() {
		held = make([]byte, 12<<20)
		select {
		case <-stopped:
		case <-time.After(20 * time.Second):
			t.Error("not stopped")
		}
		held[0] = 1
	}, func() { close(stopped) })
	if grown < 8<<20 {
		t.Errorf("%d bytes", grown)
	}
}

type node struct {
	next *node
	_    [6]uint64
}

// What is garbage already does not count, however long the marking takes.
func TestHeapCountsNoGarbage(t *testing.T) {
	if !Exact(t) {
		return
	}
	var first *node // a long list: slow to mark, by one worker
	for range 1 << 20 {
		first = &node{next: first}
	}
	grown := Heap(1<<40, func() {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				var last []byte
				for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Microsecond) {
					last = make([]byte, 32<<10)
				}
				_ = last
			})
		}
		wg.Wait()
	}, nil)
	if first.next == nil || grown > 4<<20 {
		t.Errorf("%.1f MiB, and nobody holds more than 0.2", float64(grown)/(1<<20))
	}
}
