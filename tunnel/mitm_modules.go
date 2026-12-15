package tunnel

import C "github.com/metacubex/mihomo/constant"

// Only rules belonging to this connection's scopes participate in either phase.
type scopedRules []C.RewriteRule

func (s scopedRules) SearchInRequest(do func(C.Rewrite) bool) bool {
	for _, rules := range s {
		if rules.SearchInRequest(do) {
			return true
		}
	}
	return false
}

func (s scopedRules) SearchInResponse(do func(C.Rewrite) bool) bool {
	for _, rules := range s {
		if rules.SearchInResponse(do) {
			return true
		}
	}
	return false
}

func selectMitmLayers(layers []*C.MitmConfig, metadata *C.Metadata, prefilter mitmPrefilterResult) (*C.MitmConfig, mitmDecision) {
	host := prefilter.host
	if host == "" {
		host = metadata.RuleHost()
	}
	var matches scopedRules
	for _, layer := range layers {
		if !layer.ShouldHandle(metadata.DstPort) {
			continue
		}
		if (layer.AllPorts || layer.RequireProtocol) && prefilter.host == "" {
			continue
		}
		// Plain HTTP selectors require a parsed HTTP authority. A TLS SNI
		// or an unclassified connection's fallback host is not sufficient.
		if layer.HTTPOnly && (!prefilter.plainHTTP || prefilter.host == "") {
			continue
		}
		if layer.HasDomainFilter() && prefilter.encryptedSNI {
			switch layer.EncryptedSNIPolicy {
			case C.MitmEncryptedSNIReject:
				return nil, mitmDecisionReject
			case C.MitmEncryptedSNIMitm:
			default:
				continue
			}
		} else if !layer.ShouldHandleDomain(host) {
			continue
		}
		matches = append(matches, layer.Rules)
	}
	if len(matches) == 0 {
		return nil, mitmDecisionSkip
	}
	if prefilter.host != "" && !prefilter.encryptedSNI {
		metadata.SniffHost = prefilter.host
	}
	return &C.MitmConfig{Enable: true, Rules: matches}, mitmDecisionHandle
}
