package main

import (
	"context"
	"errors"
	"io"
	"log/slog"

	observerpb "github.com/cilium/cilium/api/v1/observer"
	goldmanepb "github.com/hown3d/goldmane-hubble-bridge/goldmane/gen/proto"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type bridgeServer struct {
	goldmaneClient goldmanepb.FlowsClient
	kubeClient     kubernetes.Interface
	kubeNamespace  string
}

const defaultPageSize = 50

var _ observerpb.ObserverServer = (*bridgeServer)(nil)

// GetFlows implements [observer.ObserverServer].
func (b *bridgeServer) GetFlows(req *observerpb.GetFlowsRequest, stream grpc.ServerStreamingServer[observerpb.GetFlowsResponse]) error {
	slog.Debug("got flow request", "request", req.String())

	// TODO: validate flow request filters. Some filters we cannot process and therefore must return an error to the user instead of returning the wrong flows

	// TODO: post request filter. We cannot server side filter some fields, e.g. destination service, but we can client side filter them before returning to the original client
	if err := b.handleList(req, stream); err != nil {
		return toStatusError(err)
	}
	if req.Follow {
		if err := b.handleFollow(req, stream); err != nil {
			return toStatusError(err)
		}
	}
	return nil
}

func (b *bridgeServer) handleFollow(req *observerpb.GetFlowsRequest, stream grpc.ServerStreamingServer[observerpb.GetFlowsResponse]) error {
	flowBatchChan := make(chan []*observerpb.Flow)
	sm := NewStreamManager(defaultTimeout, flowBatchChan)
	g, gCtx := errgroup.WithContext(stream.Context())
	goldmaneFilters, err := protoFiltersForFlowRequest(req)
	if err != nil {
		return err
	}

	for _, filter := range goldmaneFilters {
		goldmaneReq := &goldmanepb.FlowStreamRequest{
			StartTimeGte: req.GetSince().GetSeconds(),
			Filter:       filter,
		}
		slog.Debug("goldmane request", "request", goldmaneReq.String())

		g.Go(func() error {
			streamingClient, err := b.goldmaneClient.Stream(gCtx, goldmaneReq)
			if err != nil {
				return err
			}

			for {
				res, err := streamingClient.Recv()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				hubbleFlow := protoFlowFromGoldmaneFlow(res.GetFlow())
				if err := sm.Ingest(res.GetId(), hubbleFlow.GetTime().AsTime(), hubbleFlow); err != nil {
					slog.Error("ingesting hubble flow", "error", err)
				}
			}
		})
	}

	g.Go(func() error {
		sm.Start(gCtx)
		return nil
	})

	g.Go(func() error {
		for {
			select {
			case flows := <-flowBatchChan:
				for _, flow := range flows {
					if err := b.sendFlow(flow, stream); err != nil {
						return err
					}
				}
			case <-gCtx.Done():
				return nil
			}
		}
	})
	return g.Wait()
}

func (b *bridgeServer) handleList(req *observerpb.GetFlowsRequest, stream grpc.ServerStreamingServer[observerpb.GetFlowsResponse]) error {
	hubbleFlowMap := newOrderedFlows()
	pageSize := defaultPageSize
	if req.Number != 0 && req.Number < defaultPageSize {
		pageSize = int(req.Number)
	}

	goldmaneFilters, err := protoFiltersForFlowRequest(req)
	if err != nil {
		return err
	}

	var reqs []*goldmanepb.FlowListRequest
	for _, filter := range goldmaneFilters {
		goldmaneListReq := &goldmanepb.FlowListRequest{
			StartTimeGte: req.GetSince().GetSeconds(),
			StartTimeLt:  req.GetUntil().GetSeconds(),
			Page:         0,
			PageSize:     int64(pageSize),
			Filter:       filter,
		}
		reqs = append(reqs, goldmaneListReq)
	}

	for _, goldmaneReq := range reqs {
		slog.Debug("goldmane request", "request", goldmaneReq.String())
		goldmaneCtx, cancel := context.WithTimeout(stream.Context(), defaultTimeout)
		defer cancel()
		res, err := b.goldmaneClient.List(goldmaneCtx, goldmaneReq)
		if err != nil {
			return err
		}
		slog.Debug("goldmane response metadata", "meta", res.GetMeta().String())
		for _, flowRes := range res.Flows {
			flow := flowRes.GetFlow()
			hubbleFlow := protoFlowFromGoldmaneFlow(flow)
			slog.Debug("hubble flow", "flow", flow.String(), "id", flowRes.GetId())
			hubbleFlowMap.Insert(flowRes.GetId(), hubbleFlow.GetTime().AsTime(), hubbleFlow)
		}
	}

	var flowCounter uint64
	for _, flow := range hubbleFlowMap.Iter() {
		flowCounter++
		if req.Number != 0 && flowCounter > req.Number {
			break
		}
		if err := b.sendFlow(flow, stream); err != nil {
			return err
		}
	}
	return nil
}

func (b *bridgeServer) sendFlow(flow *observerpb.Flow, stream grpc.ServerStreamingServer[observerpb.GetFlowsResponse]) error {
	if err := stream.Send(&observerpb.GetFlowsResponse{
		ResponseTypes: &observerpb.GetFlowsResponse_Flow{
			Flow: flow,
		},
		// goldmane does not know about the node
		NodeName: "",
		Time:     flow.GetTime(),
	}); err != nil {
		return err
	}
	return nil
}

// GetNamespaces implements [observer.ObserverServer].
func (b *bridgeServer) GetNamespaces(ctx context.Context, _ *observerpb.GetNamespacesRequest) (*observerpb.GetNamespacesResponse, error) {
	list, err := b.kubeClient.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	resp := &observerpb.GetNamespacesResponse{}
	for _, ns := range list.Items {
		resp.Namespaces = append(resp.Namespaces, &observerpb.Namespace{
			Cluster:   "",
			Namespace: ns.Name,
		})
	}
	return resp, nil
}

// GetNodes implements [observer.ObserverServer].
func (b *bridgeServer) GetNodes(ctx context.Context, _ *observerpb.GetNodesRequest) (*observerpb.GetNodesResponse, error) {
	list, err := b.kubeClient.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	resp := &observerpb.GetNodesResponse{}
	for _, node := range list.Items {
		resp.Nodes = append(resp.Nodes, &observerpb.Node{
			Name: node.Name,
		})
	}
	return resp, nil
}

// ServerStatus implements [observer.ObserverServer].
func (b *bridgeServer) ServerStatus(ctx context.Context, _ *observerpb.ServerStatusRequest) (*observerpb.ServerStatusResponse, error) {
	calicoHealth, err := b.calicoNodesStatus(ctx)
	if err != nil {
		return nil, err
	}
	unavailableNodes := calicoHealth.unavailableNodes()
	return &observerpb.ServerStatusResponse{
		NumFlows:  0,
		MaxFlows:  0,
		SeenFlows: 0,
		UptimeNs:  0,
		NumConnectedNodes: &wrapperspb.UInt32Value{
			Value: uint32(calicoHealth.connectedNodes()),
		},
		NumUnavailableNodes: &wrapperspb.UInt32Value{
			Value: uint32(len(unavailableNodes)),
		},
		UnavailableNodes: unavailableNodes,
		Version:          "goldmane",
		FlowsRate:        0,
	}, nil
}

type calicoNodeHealth map[string]bool

func (c calicoNodeHealth) unavailableNodes() []string {
	var unavailableNodes []string
	for node, healthy := range c {
		if !healthy {
			unavailableNodes = append(unavailableNodes, node)
		}
	}
	return unavailableNodes
}
func (c calicoNodeHealth) connectedNodes() int {
	return len(c) - len(c.unavailableNodes())
}

func (b *bridgeServer) calicoNodesStatus(ctx context.Context) (calicoNodeHealth, error) {
	podList, err := b.kubeClient.CoreV1().Pods(b.kubeNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: metav1.FormatLabelSelector(&metav1.LabelSelector{
			MatchLabels: map[string]string{
				"k8s-app": "calico-node",
			},
		}),
	})
	if err != nil {
		return nil, err
	}

	healthMap := calicoNodeHealth{}
	for _, pod := range podList.Items {
		running := pod.Status.Phase == corev1.PodRunning
		var ready bool
		for _, container := range pod.Status.ContainerStatuses {
			if container.Name != "calico-node" {
				continue
			}
			ready = container.Ready
		}
		health := running && ready
		currentHealth, ok := healthMap[pod.Spec.NodeName]
		if !ok {
			healthMap[pod.Spec.NodeName] = health
		}
		// if there is already a pod that's marked healthy and one that's not healthy, override
		if currentHealth && !health {
			healthMap[pod.Spec.NodeName] = health
		}
	}
	return healthMap, nil
}

// GetAgentEvents implements [observer.ObserverServer].
func (b *bridgeServer) GetAgentEvents(*observerpb.GetAgentEventsRequest, grpc.ServerStreamingServer[observerpb.GetAgentEventsResponse]) error {
	return status.Error(codes.Unimplemented, "get agent events is not implemented")
}

// GetDebugEvents implements [observer.ObserverServer].
func (b *bridgeServer) GetDebugEvents(*observerpb.GetDebugEventsRequest, grpc.ServerStreamingServer[observerpb.GetDebugEventsResponse]) error {
	return status.Error(codes.Unimplemented, "get agent events is not implemented")
}

func toStatusError(err error) error {
	code := codes.Internal
	for _, err := range unwrapErrors(err) {
		if _, ok := errors.AsType[errUnsupportedFilter](err); ok {
			code = codes.InvalidArgument
		}
	}
	return status.Error(code, err.Error())
}

func unwrapErrors(err error) []error {
	switch x := err.(type) {
	case interface{ Unwrap() error }:
		err = x.Unwrap()
		if err == nil {
			return nil
		}
		return []error{err}
	case interface{ Unwrap() []error }:
		return x.Unwrap()
	default:
		return nil
	}
}
