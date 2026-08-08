package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/hown3d/goldmane-hubble-bridge/pkg/timeseriesmap"
)

type StreamManager struct {
	store         *timeseriesmap.Map[int64, *observerpb.Flow]
	flushInterval time.Duration
	outChan       chan<- []*observerpb.Flow

	// Watermark tracking to prevent out-of-order late data
	watermarkMu sync.RWMutex
	watermark   time.Time
}

func NewStreamManager(flushInterval time.Duration, out chan<- []*observerpb.Flow) *StreamManager {
	return &StreamManager{
		store:         timeseriesmap.New[int64, *observerpb.Flow](),
		flushInterval: flushInterval,
		outChan:       out,
	}
}

// Start begins the background flushing routine.
func (sm *StreamManager) Start(ctx context.Context) {
	ticker := time.NewTicker(sm.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			sm.flush()
		case <-ctx.Done():
			// Perform one final flush on shutdown
			sm.flush()
			close(sm.outChan)
			return
		}
	}
}

// Ingest receives data from various channels. It drops data that is older than the current watermark.
func (sm *StreamManager) Ingest(id int64, timestamp time.Time, data *observerpb.Flow) error {
	sm.watermarkMu.RLock()
	currentWatermark := sm.watermark
	sm.watermarkMu.RUnlock()

	// Reject late data to guarantee global ordering for the client
	if !currentWatermark.IsZero() && timestamp.Before(currentWatermark) {
		return fmt.Errorf("late data dropped: timestamp %v is older than watermark %v", timestamp, currentWatermark)
	}

	sm.store.Insert(id, timestamp, data)
	return nil
}

func (sm *StreamManager) flush() {
	var batch []*observerpb.Flow
	for _, flow := range sm.store.Iter() {
		batch = append(batch, flow)
	}

	if len(batch) == 0 {
		return
	}

	// Update watermark to the latest timestamp in this batch
	latestTimestamp := batch[len(batch)-1].GetTime().AsTime()

	sm.watermarkMu.Lock()
	if latestTimestamp.After(sm.watermark) {
		sm.watermark = latestTimestamp
	}
	sm.watermarkMu.Unlock()

	// Send to client/consumer
	sm.outChan <- batch
}
