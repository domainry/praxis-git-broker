package gitbroker

import (
	"net/netip"
	"testing"
)

func TestNetworkPoliciesRejectCloudMetadataAndFabricAddresses(t *testing.T) {
	for _, value := range []string{
		"168.63.129.16",
		"169.254.169.254",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::a9fe:a9fe",
		"fd00:ec2::254",
		"fd20:ce::254",
	} {
		address := netip.MustParseAddr(value)
		if allowedServiceAddress(address, false, false) {
			t.Fatalf("service policy accepted cloud metadata or fabric address %s", value)
		}
		if allowedUpstreamAddress(address, true) {
			t.Fatalf("upstream policy accepted cloud metadata or fabric address %s", value)
		}
	}
}
