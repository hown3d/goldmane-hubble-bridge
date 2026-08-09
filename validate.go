package main

import (
	"errors"
	"fmt"

	observerpb "github.com/cilium/cilium/api/v1/observer"
)

type errUnsupportedFilter struct {
	fld string
	val any
}

func (e errUnsupportedFilter) Error() string {
	return fmt.Sprintf("unsupported filter field \"%s\": value \"%v\"", e.fld, e.val)
}

func validateFilter(filter *observerpb.FlowFilter) error {
	var errs error
	// source
	if v := filter.GetSourceIdentity(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_identity",
			val: v,
		})
	}
	if v := filter.GetSourceClusterName(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_cluster_name",
			val: v,
		})
	}
	if v := filter.GetSourceIpXlated(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_ip_xlated",
			val: v,
		})
	}
	if v := filter.GetSourcePort(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_ip_port",
			val: v,
		})
	}
	if v := filter.GetSourceFqdn(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_fqdn",
			val: v,
		})
	}
	if v := filter.GetSourceIp(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_ip",
			val: v,
		})
	}
	if v := filter.GetSourceService(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "source_service",
			val: v,
		})
	}

	// destination
	if v := filter.GetDestinationIp(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "destination_ip",
			val: v,
		})
	}
	if v := filter.GetDestinationService(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "destination_service",
			val: v,
		})
	}

	// node
	if v := filter.GetNodeLabels(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "node_labels",
			val: v,
		})
	}
	if v := filter.GetNodeName(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "node_name",
			val: v,
		})
	}

	// http
	if v := filter.GetHttpHeader(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "http_header",
			val: v,
		})
	}
	if v := filter.GetHttpMethod(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "http_header",
			val: v,
		})
	}
	if v := filter.GetHttpPath(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "http_path",
			val: v,
		})
	}
	if v := filter.GetHttpStatusCode(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "http_status_code",
			val: v,
		})
	}
	if v := filter.GetHttpUrl(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "http_url",
			val: v,
		})
	}

	// tcp
	if v := filter.GetTcpFlags(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "tcp_flags",
			val: v,
		})
	}

	// trace
	if v := filter.GetIpTraceId(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "ip_trace_id",
			val: v,
		})
	}
	if v := filter.GetTraceId(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "trace_id",
			val: v,
		})
	}

	// ip
	if v := filter.GetIpVersion(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "ip_version",
			val: v,
		})
	}

	if v := filter.GetUuid(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "uuid",
			val: v,
		})
	}

	if v := filter.GetDnsQuery(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "dns",
			val: v,
		})
	}

	if v := filter.GetDnsQuery(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "dns_query",
			val: v,
		})
	}

	if v := filter.GetEncrypted(); v != nil {
		errs = errors.Join(errs, errUnsupportedFilter{
			fld: "encrypted",
			val: v,
		})
	}

	return errs
}
