package gitbroker

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	handlers "github.com/domainry/praxis-git-broker/internal/handlers/gitbroker"
)

var (
	errUpstream        = errors.New("Git upstream unavailable")
	upstreamCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	upstreamNAT64      = netip.MustParsePrefix("64:ff9b::/96")
	upstreamLocalNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	upstreamAzure      = netip.MustParseAddr("168.63.129.16")
	upstreamAWSMetaV6  = netip.MustParseAddr("fd00:ec2::254")
	upstreamGCPMetaV6  = netip.MustParseAddr("fd20:ce::254")
)

type UpstreamConfig struct {
	AllowedPrivateHosts  []string
	MaximumResponseBytes int64
}

type Upstream struct {
	privateHosts map[string]struct{}
	maximumBytes int64
}

func NewUpstream(config UpstreamConfig) (*Upstream, error) {
	privateHosts := make(map[string]struct{}, len(config.AllowedPrivateHosts))
	for _, raw := range config.AllowedPrivateHosts {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if !validHost(host) || net.ParseIP(host) != nil || host == "localhost" {
			return nil, errUpstream
		}
		privateHosts[host] = struct{}{}
	}
	if config.MaximumResponseBytes < 1<<20 || config.MaximumResponseBytes > 8<<30 {
		return nil, errUpstream
	}
	return &Upstream{privateHosts: privateHosts, maximumBytes: config.MaximumResponseBytes}, nil
}

func (upstream *Upstream) RoundTrip(
	ctx context.Context,
	target domain.RepositoryTarget,
	credential domain.Credential,
	input handlers.ProxyUpstreamRequest,
) (handlers.ProxyUpstreamResponse, error) {
	if upstream == nil || ctx == nil || target.Validate() != nil || input.Method.Validate() != nil ||
		input.Service.Validate() != nil || input.ReadBody == nil {
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	origin, err := url.Parse(target.UpstreamOrigin)
	if err != nil {
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	host := strings.ToLower(strings.TrimSuffix(origin.Hostname(), "."))
	port := origin.Port()
	if port == "" {
		port = "443"
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	_, privateAllowed := upstream.privateHosts[host]
	pinned := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if !allowedUpstreamAddress(address, privateAllowed) {
			return handlers.ProxyUpstreamResponse{}, errUpstream
		}
		pinned = append(pinned, address)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			requestedHost, requestedPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil || requestedHost != host || requestedPort != port || network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, errUpstream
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
		ForceAttemptHTTP2: true, DisableCompression: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 16,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
	}
	defer transport.CloseIdleConnections()
	return upstream.exchange(ctx, transport, origin, target, credential, input)
}

func (upstream *Upstream) exchange(ctx context.Context, transport http.RoundTripper, origin *url.URL, target domain.RepositoryTarget, credential domain.Credential, input handlers.ProxyUpstreamRequest) (handlers.ProxyUpstreamResponse, error) {
	path := "/" + strings.Trim(target.RepositoryPath, "/")
	// Provider APIs return a namespace and project name, not a clone URL.
	if target.Provider != domain.ProviderPublic && !strings.HasSuffix(path, ".git") {
		path += ".git"
	}
	if input.Method == domain.ProtocolMethodGet {
		origin.Path = path + "/info/refs"
		origin.RawQuery = "service=" + url.QueryEscape(string(input.Service))
	} else {
		origin.Path = path + "/" + string(input.Service)
		origin.RawQuery = ""
	}
	var requestBody io.Reader
	if input.Method != domain.ProtocolMethodGet {
		requestBody = bodyReader(input.ReadBody)
	}
	request, err := http.NewRequestWithContext(ctx, string(input.Method), origin.String(), requestBody)
	if err != nil {
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	copyGitHeaders(request.Header, input.RequestHeader)
	if target.Provider != domain.ProviderPublic {
		secret := credential.Bytes()
		if len(secret) == 0 {
			return handlers.ProxyUpstreamResponse{}, errUpstream
		}
		username := providerUsername(target.Provider)
		plain := make([]byte, 0, len(username)+1+len(secret))
		plain = append(plain, username...)
		plain = append(plain, ':')
		plain = append(plain, secret...)
		encoded := make([]byte, base64.StdEncoding.EncodedLen(len(plain)))
		base64.StdEncoding.Encode(encoded, plain)
		request.Header.Set("Authorization", "Basic "+string(encoded))
		clear(secret)
		clear(plain)
		clear(encoded)
		defer request.Header.Del("Authorization")
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil || response.StatusCode >= http.StatusMultipleChoices || response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > upstream.maximumBytes {
		if response != nil {
			_ = response.Body.Close()
		}
		return handlers.ProxyUpstreamResponse{}, errUpstream
	}
	limited := &limitedReadCloser{reader: io.LimitReader(response.Body, upstream.maximumBytes+1), closer: response.Body}
	return handlers.ProxyUpstreamResponse{
		StatusCode: response.StatusCode,
		Header:     safeGitResponseHeaders(response.Header),
		ReadBody:   limited.Read,
		CloseBody:  limited.Close,
	}, nil
}

type bodyReader func([]byte) (int, error)

func (read bodyReader) Read(buffer []byte) (int, error) { return read(buffer) }

func allowedUpstreamAddress(address netip.Addr, privateAllowed bool) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || upstreamCGNAT.Contains(address) || upstreamNAT64.Contains(address) ||
		upstreamLocalNAT64.Contains(address) || address == upstreamAzure ||
		address == upstreamAWSMetaV6 || address == upstreamGCPMetaV6 {
		return false
	}
	return !address.IsPrivate() || privateAllowed
}

func providerUsername(provider domain.ProviderKind) string {
	switch provider {
	case domain.ProviderGitHub:
		return "x-access-token"
	case domain.ProviderGitLab:
		return "oauth2"
	case domain.ProviderGitea:
		return "token"
	default:
		return ""
	}
}

func copyGitHeaders(target http.Header, source map[string][]string) {
	for name, values := range source {
		if !strings.EqualFold(name, "Accept") && !strings.EqualFold(name, "Content-Type") && !strings.EqualFold(name, "Git-Protocol") {
			continue
		}
		for _, value := range values {
			if len(value) <= 1024 && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\r\n") {
				target.Add(name, value)
			}
		}
	}
}

func safeGitResponseHeaders(source http.Header) map[string][]string {
	result := map[string][]string{}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control"} {
		for _, value := range source.Values(name) {
			if len(value) <= 1024 && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\r\n") {
				result[name] = append(result[name], value)
			}
		}
	}
	return result
}

type limitedReadCloser struct {
	reader io.Reader
	closer io.Closer
}

func (value *limitedReadCloser) Read(buffer []byte) (int, error) { return value.reader.Read(buffer) }
func (value *limitedReadCloser) Close() error                    { return value.closer.Close() }
