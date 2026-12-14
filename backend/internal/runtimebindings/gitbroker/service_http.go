package gitbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	errServiceHTTP       = errors.New("service endpoint unavailable")
	serviceCGNATPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	serviceNAT64Prefix   = netip.MustParsePrefix("64:ff9b::/96")
	serviceLocalNAT64    = netip.MustParsePrefix("64:ff9b:1::/48")
	serviceAzureFabric   = netip.MustParseAddr("168.63.129.16")
	serviceAWSMetadataV6 = netip.MustParseAddr("fd00:ec2::254")
	serviceGCPMetadataV6 = netip.MustParseAddr("fd20:ce::254")
)

type serviceHTTPConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type serviceHTTPClient struct {
	origin *url.URL
	client *http.Client
}

func newServiceHTTPClient(ctx context.Context, config serviceHTTPConfig) (*serviceHTTPClient, error) {
	if ctx == nil {
		return nil, errServiceHTTP
	}
	origin, host, port, err := serviceEndpoint(config)
	if err != nil {
		return nil, errServiceHTTP
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, errServiceHTTP
	}
	pinned := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedServiceAddress(address, config.Development, host == normalizeDevelopmentHost(config.DevelopmentHost)) {
			return nil, errServiceHTTP
		}
		pinned = append(pinned, address)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			requestedHost, requestedPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil || requestedHost != host || requestedPort != port || network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, errServiceHTTP
			}
			var last error
			for _, candidate := range pinned {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				last = dialErr
			}
			return nil, last
		},
		ForceAttemptHTTP2: true, DisableCompression: true, MaxIdleConns: 16, MaxIdleConnsPerHost: 8,
		MaxConnsPerHost: 16, IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second, MaxResponseHeaderBytes: 16 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &serviceHTTPClient{origin: origin, client: &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (client *serviceHTTPClient) CloseIdleConnections() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *serviceHTTPClient) request(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	if client == nil || client.origin == nil || client.client == nil || ctx == nil || !strings.HasPrefix(path, "/api/") || strings.ContainsAny(path, "?#") {
		return nil, errServiceHTTP
	}
	target := *client.origin
	target.Path = path
	return http.NewRequestWithContext(ctx, method, target.String(), body)
}

func serviceEndpoint(config serviceHTTPConfig) (*url.URL, string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(config.Endpoint))
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, "", "", errServiceHTTP
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	developmentHost := normalizeDevelopmentHost(config.DevelopmentHost)
	loopback := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	if !validHost(host) || config.DevelopmentHost != "" && developmentHost == "" || !config.Development && developmentHost != "" ||
		config.Development && (parsed.Scheme != "http" || !loopback && host != developmentHost) ||
		!config.Development && parsed.Scheme != "https" {
		return nil, "", "", errServiceHTTP
	}
	port := parsed.Port()
	if port == "" {
		if config.Development {
			port = "80"
		} else {
			port = "443"
		}
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, "", "", errServiceHTTP
	}
	parsed.Host = net.JoinHostPort(host, port)
	parsed.Path = ""
	return parsed, host, port, nil
}

func allowedServiceAddress(address netip.Addr, development, developmentHost bool) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || serviceCGNATPrefix.Contains(address) || serviceNAT64Prefix.Contains(address) ||
		serviceLocalNAT64.Contains(address) || address == serviceAzureFabric ||
		address == serviceAWSMetadataV6 || address == serviceGCPMetadataV6 {
		return false
	}
	if development {
		return address.IsLoopback() || developmentHost && address.IsPrivate()
	}
	return !address.IsLoopback()
}

func normalizeDevelopmentHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || host == "localhost" || net.ParseIP(host) != nil || !validHost(host) {
		return ""
	}
	return host
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsValid()
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}
