package databasehost

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	ormdriver "github.com/domainry/domainry-orm/driver"
	ormmysql "github.com/domainry/domainry-orm/mysql"
	ormpostgres "github.com/domainry/domainry-orm/postgres"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type Config struct {
	Driver     string
	DSN        string
	Schema     string
	SQLitePath string
}

func ConfigFromEnvironment() (Config, error) {
	if strings.ToLower(environment("DATABASE_DRIVER", "postgres")) != "postgres" {
		return Config{}, errors.New("DATABASE_DRIVER must be postgres")
	}
	if strings.TrimSpace(os.Getenv("APP_DB_PATH")) != "" {
		return Config{}, errors.New("APP_DB_PATH is unsupported; configure DATABASE_DSN")
	}
	config := Config{
		Driver: "postgres",
		DSN:    strings.TrimSpace(os.Getenv("DATABASE_DSN")),
		Schema: environment("DATABASE_SCHEMA", "public"),
	}
	if config.DSN == "" {
		return Config{}, errors.New("DATABASE_DSN is required for PostgreSQL")
	}
	return config, nil
}

func (config Config) Validate() error {
	switch strings.ToLower(strings.TrimSpace(config.Driver)) {
	case "sqlite":
		if strings.TrimSpace(config.SQLitePath) == "" || config.DSN != "" || config.Schema != "" {
			return errors.New("SQLite requires APP_DB_PATH and rejects DATABASE_DSN/DATABASE_SCHEMA")
		}
	case "postgres":
		if strings.TrimSpace(config.DSN) == "" {
			return errors.New("PostgreSQL requires DATABASE_DSN")
		}
	case "mysql", "tidb":
		if strings.TrimSpace(config.DSN) == "" || config.Schema != "" {
			return errors.New("MySQL/TiDB require DATABASE_DSN and reject DATABASE_SCHEMA")
		}
	default:
		return fmt.Errorf("unsupported database driver %q", config.Driver)
	}
	return nil
}

type Host struct {
	database *sql.DB
	profile  ormdriver.Profile
	renderer ormdialect.Renderer
	driver   string
}

func Open(ctx context.Context, config Config) (*Host, error) {
	if ctx == nil || config.Validate() != nil {
		return nil, errors.New("database configuration is invalid")
	}
	profile, rendererName, sqlDriver, dsn, filePath, err := resolveConnection(config)
	if err != nil {
		return nil, err
	}
	renderer, err := ormdialect.ParseRenderer(rendererName, strings.TrimSpace(config.Schema), "")
	if err != nil {
		return nil, err
	}
	database, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		return nil, errors.New("open Git broker database")
	}
	if rendererName == "sqlite" {
		database.SetMaxOpenConns(1)
	} else {
		database.SetMaxOpenConns(20)
		database.SetMaxIdleConns(5)
		database.SetConnMaxLifetime(30 * time.Minute)
	}
	pingContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.PingContext(pingContext); err != nil {
		_ = database.Close()
		return nil, errors.New("connect Git broker database")
	}
	driver := strings.ToLower(strings.TrimSpace(config.Driver))
	if err := verifyDatabaseEngine(pingContext, database, driver); err != nil {
		_ = database.Close()
		return nil, err
	}
	if filePath != "" {
		if err := secureOpenedSQLite(filePath); err != nil {
			_ = database.Close()
			return nil, err
		}
	}
	return &Host{database: database, profile: profile, renderer: renderer, driver: driver}, nil
}

func (host *Host) Close() error                   { return host.database.Close() }
func (host *Host) Ping(ctx context.Context) error { return host.database.PingContext(ctx) }
func (host *Host) Database() *sql.DB              { return host.database }
func (host *Host) Profile() ormdriver.Profile     { return host.profile }
func (host *Host) Renderer() ormdialect.Renderer  { return host.renderer }

func resolveConnection(config Config) (ormdriver.Profile, string, string, string, string, error) {
	switch strings.ToLower(strings.TrimSpace(config.Driver)) {
	case "sqlite":
		absolute, err := secureSQLitePath(config.SQLitePath)
		if err != nil {
			return nil, "", "", "", "", err
		}
		dsn := (&url.URL{Scheme: "file", Path: absolute}).String() + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
		return ormsqlite.NewProfile(), "sqlite", "sqlite", dsn, absolute, nil
	case "postgres":
		return ormpostgres.NewProfile(), "postgres", "pgx", strings.TrimSpace(config.DSN), "", nil
	case "mysql":
		return ormmysql.NewProfile(), "mysql", "mysql", strings.TrimSpace(config.DSN), "", nil
	case "tidb":
		dsn, err := tiDBDSN(config.DSN)
		if err != nil {
			return nil, "", "", "", "", err
		}
		return newTiDBProfile(), "mysql", "mysql", dsn, "", nil
	default:
		return nil, "", "", "", "", errors.New("unsupported database driver")
	}
}

func tiDBDSN(value string) (string, error) {
	config, err := mysqldriver.ParseDSN(strings.TrimSpace(value))
	if err != nil {
		return "", errors.New("DATABASE_DSN is not a valid TiDB DSN")
	}
	if config.Params == nil {
		config.Params = map[string]string{}
	}
	for key := range config.Params {
		if strings.EqualFold(key, "tidb_skip_isolation_level_check") {
			return "", errors.New("TiDB isolation-level checks cannot be disabled")
		}
		if strings.EqualFold(key, "tidb_txn_mode") {
			delete(config.Params, key)
		}
	}
	config.Params["tidb_txn_mode"] = "'pessimistic'"
	return config.FormatDSN(), nil
}

func verifyDatabaseEngine(ctx context.Context, database *sql.DB, driver string) error {
	if driver != "mysql" && driver != "tidb" {
		return nil
	}
	var version string
	if err := database.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return errors.New("verify database engine")
	}
	isTiDB := strings.Contains(strings.ToLower(version), "tidb")
	if driver == "tidb" && !isTiDB || driver == "mysql" && isTiDB {
		return errors.New("database driver does not match server engine")
	}
	return nil
}

func secureSQLitePath(value string) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(value))
	if err != nil || strings.TrimSpace(value) == "" {
		return "", errors.New("SQLite database path is invalid")
	}
	directory := filepath.Dir(absolute)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || directoryInfo.Mode().Perm()&0o022 != 0 {
		return "", errors.New("SQLite database directory is unsafe")
	}
	information, statErr := os.Lstat(absolute)
	if errors.Is(statErr, os.ErrNotExist) {
		file, createErr := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if createErr != nil {
			return "", errors.New("create SQLite database")
		}
		if closeErr := file.Close(); closeErr != nil {
			return "", errors.New("close SQLite database")
		}
		information, statErr = os.Lstat(absolute)
	}
	if statErr != nil || !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 || information.Mode().Perm()&0o077 != 0 {
		return "", errors.New("SQLite database file is unsafe")
	}
	if stat, ok := information.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		return "", errors.New("SQLite database must have exactly one link")
	}
	return absolute, nil
}

func secureOpenedSQLite(path string) error {
	information, err := os.Lstat(path)
	if err != nil || !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 || information.Mode().Perm()&0o077 != 0 {
		return errors.New("SQLite database file is unsafe")
	}
	if stat, ok := information.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		return errors.New("SQLite database must have exactly one link")
	}
	return nil
}

func environment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
