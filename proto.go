package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/cilium/cilium/pkg/monitor/api"
	goldmanepb "github.com/hown3d/goldmane-hubble-bridge/goldmane/gen/proto"

	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/types"
)

func protoFiltersForFlowRequest(req *observerpb.GetFlowsRequest) ([]*goldmanepb.Filter, error) {
	var filters []*goldmanepb.Filter
	if len(req.GetWhitelist()) == 0 {
		filters = append(filters, &goldmanepb.Filter{})
	}

	for _, filter := range req.GetWhitelist() {
		if err := validateFilter(filter); err != nil {
			return nil, err
		}
		goldmaneFilter, err := protoFilterFromFlowFilter(filter)
		if err != nil {
			return nil, err
		}
		filters = append(filters, goldmaneFilter)
	}
	return filters, nil
}

func protoFilterFromFlowFilter(filter *observerpb.FlowFilter) (*goldmanepb.Filter, error) {
	goldmaneFilter := &goldmanepb.Filter{}
	for _, v := range filter.GetVerdict() {
		if v == observerpb.Verdict_AUDIT {
			goldmaneFilter.PendingActions = append(goldmaneFilter.PendingActions, goldmanepb.Action_Deny)
		} else {
			goldmaneFilter.Actions = append(goldmaneFilter.Actions, protoVerdictToAction(v))
		}
	}
	var allSources []types.NamespacedName
	allSources = append(allSources, toNamespacedNames(filter.GetSourcePod())...)
	allSources = append(allSources, toNamespacedNamesWorkload(filter.GetSourceWorkload())...)
	for _, source := range allSources {
		if source.Name != "" {
			goldmaneFilter.SourceNames = append(goldmaneFilter.SourceNames, &goldmanepb.StringMatch{
				Value: source.Name,
				Type:  goldmanepb.MatchType_Exact,
			})
		}
		if source.Namespace != "" {
			goldmaneFilter.SourceNamespaces = append(goldmaneFilter.SourceNamespaces, &goldmanepb.StringMatch{
				Value: source.Namespace,
				Type:  goldmanepb.MatchType_Exact,
			})
		}
	}

	var allDestinations []types.NamespacedName
	allDestinations = append(allDestinations, toNamespacedNames(filter.GetDestinationPod())...)
	allDestinations = append(allDestinations, toNamespacedNamesWorkload(filter.GetDestinationWorkload())...)
	for _, dest := range allDestinations {
		if dest.Name != "" {
			goldmaneFilter.DestNames = append(goldmaneFilter.DestNames, &goldmanepb.StringMatch{
				Value: dest.Name,
				Type:  goldmanepb.MatchType_Exact,
			})
		}
		if dest.Namespace != "" {
			goldmaneFilter.DestNamespaces = append(goldmaneFilter.DestNamespaces, &goldmanepb.StringMatch{
				Value: dest.Namespace,
				Type:  goldmanepb.MatchType_Exact,
			})
		}
	}

	for _, proto := range filter.GetProtocol() {
		goldmaneFilter.Protocols = append(goldmaneFilter.Protocols, &goldmanepb.StringMatch{
			Value: proto,
			Type:  goldmanepb.MatchType_Exact,
		})
	}

	for _, port := range filter.GetDestinationPort() {
		intPort, err := strconv.ParseInt(port, 10, 32)
		if err != nil {
			return nil, err
		}
		goldmaneFilter.DestPorts = append(goldmaneFilter.DestPorts, &goldmanepb.PortMatch{
			Port: intPort,
		})
	}
	return goldmaneFilter, nil
}

func protoFlowFromGoldmaneFlow(flow *goldmanepb.Flow) *observerpb.Flow {
	key := flow.GetKey()
	sourceEndpointType := key.GetSourceType()
	destEndpointType := key.GetDestType()
	policyTrace := key.GetPolicies()

	type policyKey struct {
		Kind string
		types.NamespacedName
	}

	enforcedGoldmanePolicies := map[policyKey]*goldmanepb.PolicyHit{}
	pendingGoldmanePolicies := map[policyKey]*goldmanepb.PolicyHit{}
	allGoldmanePolicies := map[policyKey]*goldmanepb.PolicyHit{}
	for _, pol := range policyTrace.GetEnforcedPolicies() {
		enforcedGoldmanePolicies[policyKey{
			Kind: goldmanepb.PolicyKind_name[int32(pol.GetKind())],
			NamespacedName: types.NamespacedName{
				Name:      pol.GetName(),
				Namespace: pol.GetNamespace(),
			},
		}] = pol
	}
	for _, pol := range policyTrace.GetPendingPolicies() {
		key := policyKey{
			Kind: goldmanepb.PolicyKind_name[int32(pol.GetKind())],
			NamespacedName: types.NamespacedName{
				Name:      pol.GetName(),
				Namespace: pol.GetNamespace(),
			},
		}
		pendingGoldmanePolicies[key] = pol
	}

	maps.Insert(allGoldmanePolicies, maps.All(pendingGoldmanePolicies))
	maps.Insert(allGoldmanePolicies, maps.All(enforcedGoldmanePolicies))
	allGoldmanePoliciesSlice := slices.Collect(maps.Values(allGoldmanePolicies))

	var (
		sourceIP netip.Addr
		destIP   netip.Addr
	)
	if len(flow.SourceIps) > 0 {
		sourceIP, _ = netip.ParseAddr(flow.SourceIps[0])
	}
	if len(flow.DestIps) > 0 {
		destIP, _ = netip.ParseAddr(flow.DestIps[0])
	}

	hubbleFlow := &observerpb.Flow{
		Time: timestamppb.New(time.Unix(flow.GetStartTime(), 0)),
		Emitter: &observerpb.Emitter{
			Name: "Goldmane",
		},
		Verdict: protoActionToVerdict(key.GetAction()),
		EventType: &observerpb.CiliumEventType{
			// TODO: different event types
			Type: api.MessageTypePolicyVerdict,
		},
		// Tunnel:  &observerpb.Tunnel{},
		Source: &observerpb.Endpoint{
			Namespace: key.GetSourceNamespace(),
			Labels:    flow.GetSourceLabels(),
		},
		Destination: &observerpb.Endpoint{
			Namespace: key.GetDestNamespace(),
			Labels:    flow.GetDestLabels(),
		},
		Type:             observerpb.FlowType_L3_L4,
		NodeName:         "",
		NodeLabels:       []string{},
		TrafficDirection: protoTrafficDirectionFromReporter(key.GetReporter()),
		IP:               &observerpb.IP{},
	}

	if sourceIP.IsValid() {
		if sourceIP.Is4() {
			hubbleFlow.IP.IpVersion = observerpb.IPVersion_IPv4
		}
		if sourceIP.Is6() {
			hubbleFlow.IP.IpVersion = observerpb.IPVersion_IPv6
		}
		hubbleFlow.IP.Source = sourceIP.String()
	}
	if destIP.IsValid() {
		hubbleFlow.IP.Destination = destIP.String()
	}

	for key, pol := range pendingGoldmanePolicies {
		// We only care about reporting AUDIT if the policy would have actually denied the request
		if pol.Action != goldmanepb.Action_Deny {
			continue
		}
		_, ok := enforcedGoldmanePolicies[key]
		if !ok {
			slog.Debug("set verdict audit, pending policy is not in enforced policies", "pending policy", key)
			hubbleFlow.Verdict = observerpb.Verdict_AUDIT
		}
	}

	// TODO: reply is something we cannot check at the moment, because there is no information about this in goldmane.
	// hubbleFlow.IsReply = wrapperspb.Bool(hubbleFlow.TrafficDirection == observerpb.TrafficDirection_INGRESS)

	if hubbleFlow.TrafficDirection == observerpb.TrafficDirection_EGRESS {
		hubbleFlow.EgressDeniedBy = protoPolicyHitsToHubblePolicies(allGoldmanePoliciesSlice, func(action goldmanepb.Action) bool {
			return action == goldmanepb.Action_Deny
		})

		hubbleFlow.EgressAllowedBy = protoPolicyHitsToHubblePolicies(allGoldmanePoliciesSlice, func(action goldmanepb.Action) bool {
			return action == goldmanepb.Action_Allow
		})
	}

	if hubbleFlow.TrafficDirection == observerpb.TrafficDirection_INGRESS {
		hubbleFlow.IngressDeniedBy = protoPolicyHitsToHubblePolicies(allGoldmanePoliciesSlice, func(action goldmanepb.Action) bool {
			return action == goldmanepb.Action_Deny
		})
		hubbleFlow.IngressAllowedBy = protoPolicyHitsToHubblePolicies(allGoldmanePoliciesSlice, func(action goldmanepb.Action) bool {
			return action == goldmanepb.Action_Allow
		})
	}

	if hubbleFlow.Verdict == observerpb.Verdict_DROPPED || hubbleFlow.Verdict == observerpb.Verdict_AUDIT {
		if len(hubbleFlow.EgressDeniedBy) > 0 || len(hubbleFlow.IngressDeniedBy) > 0 {
			hubbleFlow.DropReasonDesc = observerpb.DropReason_POLICY_DENIED
		}
	}

	if sourceEndpointType == goldmanepb.EndpointType_WorkloadEndpoint {
		hubbleFlow.Source.PodName = key.GetSourceName()
		hubbleFlow.SourceNames = append(hubbleFlow.SourceNames, key.GetSourceName())
	} else {
		endpointName := goldmanepb.EndpointType_name[int32(sourceEndpointType)]
		hubbleFlow.Source.Workloads = []*observerpb.Workload{
			{
				Kind: endpointName,
				Name: key.GetSourceName(),
			},
		}
		hubbleFlow.SourceNames = append(hubbleFlow.SourceNames, fmt.Sprintf("%s/%s", endpointName, key.GetSourceName()))
	}

	if destEndpointType == goldmanepb.EndpointType_WorkloadEndpoint {
		hubbleFlow.Destination.PodName = key.GetDestName()
		hubbleFlow.DestinationNames = append(hubbleFlow.DestinationNames, key.GetDestName())
	} else {
		endpointName := goldmanepb.EndpointType_name[int32(destEndpointType)]
		hubbleFlow.Destination.Workloads = []*observerpb.Workload{
			{
				Kind: endpointName,
				Name: key.GetDestName(),
			},
		}
		hubbleFlow.DestinationNames = append(hubbleFlow.DestinationNames, fmt.Sprintf("%s/%s", endpointName, key.GetDestName()))
	}

	if svcName := key.GetDestServiceName(); svcName != "-" && svcName != "" {
		hubbleFlow.DestinationService = &observerpb.Service{
			Name: key.GetDestServiceName(),
		}
		hubbleFlow.DestinationNames = append(hubbleFlow.DestinationNames, svcName)
		if svcNamespace := key.GetDestServiceNamespace(); svcNamespace != "-" && svcNamespace != "" {
			hubbleFlow.DestinationService.Namespace = svcNamespace
			hubbleFlow.DestinationNames = append(hubbleFlow.DestinationNames, fmt.Sprintf("%s.%s", svcName, svcNamespace))
		}
	}

	if proto := key.GetProto(); proto != "" {
		hubbleFlow.L4 = &observerpb.Layer4{}
		switch strings.ToLower(proto) {
		case "tcp":
			hubbleFlow.L4.Protocol = &observerpb.Layer4_TCP{
				TCP: &observerpb.TCP{
					DestinationPort: uint32(key.GetDestPort()),
				},
			}
		case "udp":
			hubbleFlow.L4.Protocol = &observerpb.Layer4_UDP{
				UDP: &observerpb.UDP{
					DestinationPort: uint32(key.GetDestPort()),
				},
			}
		case "sctp":
			hubbleFlow.L4.Protocol = &observerpb.Layer4_SCTP{
				SCTP: &observerpb.SCTP{
					DestinationPort: uint32(key.GetDestPort()),
				},
			}
		case "icmp":
			hubbleFlow.L4.Protocol = &observerpb.Layer4_ICMPv4{
				ICMPv4: &observerpb.ICMPv4{},
			}
		}
	}

	return hubbleFlow
}

func protoTrafficDirectionFromReporter(reporter goldmanepb.Reporter) observerpb.TrafficDirection {
	switch reporter {
	case goldmanepb.Reporter_Dst:
		return observerpb.TrafficDirection_INGRESS
	case goldmanepb.Reporter_Src:
		return observerpb.TrafficDirection_EGRESS
	}
	return observerpb.TrafficDirection_TRAFFIC_DIRECTION_UNKNOWN
}
func protoPolicyHitsToHubblePolicies(policyHits []*goldmanepb.PolicyHit, filter func(action goldmanepb.Action) bool) []*observerpb.Policy {
	var hubblePolicies []*observerpb.Policy
	for _, policy := range policyHits {
		policyKind := policy.GetKind()
		if !filter(policy.GetAction()) {
			continue
		}
		hubblePolicies = append(hubblePolicies, &observerpb.Policy{
			Name:      policy.GetName(),
			Namespace: policy.GetNamespace(),
			Labels: []string{
				fmt.Sprintf("calico-tier=%s", policy.GetTier()),
			},
			Kind: goldmanepb.PolicyKind_name[int32(policyKind)],
		})
	}
	return hubblePolicies
}

func protoVerdictToAction(v observerpb.Verdict) goldmanepb.Action {
	switch v {
	case observerpb.Verdict_DROPPED:
		return goldmanepb.Action_Deny
	default:
		return goldmanepb.Action_Pass
	}
}
func protoActionToVerdict(a goldmanepb.Action) observerpb.Verdict {
	switch a {
	case goldmanepb.Action_Pass, goldmanepb.Action_Allow:
		return observerpb.Verdict_FORWARDED
	case goldmanepb.Action_Deny:
		return observerpb.Verdict_DROPPED
	case goldmanepb.Action_ActionUnspecified:
		return observerpb.Verdict_VERDICT_UNKNOWN
	default:
		return observerpb.Verdict_VERDICT_UNKNOWN
	}
}

func toNamespacedNames(names []string) []types.NamespacedName {
	namspacedNames := make([]types.NamespacedName, 0, len(names))
	for _, s := range names {
		namspacedNames = append(namspacedNames, extractNamespacedName(s))
	}
	return namspacedNames
}
func toNamespacedNamesWorkload(workloads []*observerpb.Workload) []types.NamespacedName {
	namspacedNames := make([]types.NamespacedName, 0, len(workloads))
	for _, w := range workloads {
		// Unfortunately it's not possible in goldmane filter to filter for endpoint type.
		namspacedNames = append(namspacedNames, types.NamespacedName{
			Name: w.GetName(),
		})
	}
	return namspacedNames
}

func extractNamespacedName(name string) types.NamespacedName {
	namespacedName := types.NamespacedName{}
	if strings.ContainsRune(name, types.Separator) {
		splits := strings.Split(name, string(types.Separator))
		switch len(splits) {
		case 1:
			namespacedName.Namespace = splits[0]
		case 2:
			namespacedName.Namespace = splits[0]
			namespacedName.Name = splits[1]
		}
	} else {
		namespacedName.Name = name
	}
	return namespacedName
}
