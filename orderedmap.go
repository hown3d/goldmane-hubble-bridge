package main

import (
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/hown3d/goldmane-hubble-bridge/pkg/timeseriesmap"
)

type orderedFlows struct {
	*timeseriesmap.Map[int64, *observerpb.Flow]
}

func newOrderedFlows() *orderedFlows {
	return &orderedFlows{
		Map: timeseriesmap.New[int64, *observerpb.Flow](),
	}
}
