package composition

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/domainry/praxis-git-broker/internal/composition/databasehost"
)

const servicePort = "31950"

type Options struct {
	Database                databasehost.Config
	BindHost                string
	PublicOrigin            string
	RuntimeIssuer           string
	RuntimeTrustBundleFile  string
	IdentityEndpoint        string
	WorkloadKeyID           string
	WorkloadPrivateKeyFile  string
	ControlEndpoint         string
	SecretEndpoint          string
	AllowedPrivateHosts     []string
	Development             bool
	DevelopmentPublicHost   string
	DevelopmentIdentityHost string
	DevelopmentControlHost  string
	DevelopmentSecretHost   string
}

func OptionsFromEnvironment() (Options, error) {
	database, err := databasehost.ConfigFromEnvironment()
	if err != nil {
		return Options{}, err
	}
	development, err := parseBoolean("PRAXIS_GIT_BROKER_DEVELOPMENT")
	if err != nil {
		return Options{}, err
	}
	options := Options{
		Database: database, BindHost: environment("PRAXIS_GIT_BROKER_BIND_HOST", "0.0.0.0"),
		PublicOrigin:            strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_PUBLIC_ORIGIN")),
		RuntimeIssuer:           strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_RUNTIME_ISSUER")),
		RuntimeTrustBundleFile:  strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_TRUST_BUNDLE_FILE")),
		IdentityEndpoint:        strings.TrimSpace(os.Getenv("IDENTITY_ENDPOINT")),
		WorkloadKeyID:           strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_WORKLOAD_KEY_ID")),
		WorkloadPrivateKeyFile:  strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_WORKLOAD_PRIVATE_KEY_FILE")),
		ControlEndpoint:         strings.TrimSpace(os.Getenv("PRAXIS_CONTROL_SERVICE_ENDPOINT")),
		SecretEndpoint:          strings.TrimSpace(os.Getenv("PRAXIS_SECRET_ENDPOINT")),
		AllowedPrivateHosts:     splitList(os.Getenv("PRAXIS_GIT_BROKER_ALLOWED_PRIVATE_HOSTS")),
		Development:             development,
		DevelopmentPublicHost:   strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_PUBLIC_HOST")),
		DevelopmentIdentityHost: strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_IDENTITY_HOST")),
		DevelopmentControlHost:  strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_CONTROL_HOST")),
		DevelopmentSecretHost:   strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_SECRET_HOST")),
	}
	if err := options.Validate(); err != nil {
		return Options{}, err
	}
	return options, nil
}

func (options Options) Validate() error {
	if options.Database.Validate() != nil || strings.TrimSpace(options.BindHost) == "" {
		return errors.New("Git broker options are invalid")
	}
	return nil
}

func parseBoolean(name string) (bool, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, errors.New(name + " must be a boolean")
	}
	return parsed, nil
}

func environment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func splitList(raw string) []string {
	var values []string
	for _, value := range strings.Split(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func nonEmpty(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return []string{strings.TrimSpace(value)}
}
