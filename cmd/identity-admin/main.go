// identity-admin exposes existing operator-only service enrollment without a
// network listener. The receiving service is fixed in this executable.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func run(ctx context.Context, args []string, getenv func(string) string) error {
	failed := errors.New("identity service operation failed")
	if ctx == nil || getenv == nil || len(args) != 1 || !filepath.IsAbs(args[0]) {
		return failed
	}
	info, err := os.Stat(args[0])
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16<<10 {
		return failed
	}
	f, err := os.Open(args[0])
	if err != nil {
		return failed
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return failed
	}
	station := getenv("STATION_ID")
	op, err := serviceidentity.ReadOperatorRequest(f, station, "core")
	if err != nil || getenv("STATION_DATABASE_URL") == "" {
		return failed
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, getenv("STATION_DATABASE_URL"))
	if err != nil {
		return failed
	}
	defer pool.Close()
	if migrations.Check(ctx, pool, station) != nil || op.Apply(ctx, pool) != nil {
		return failed
	}
	return nil
}

func main() {
	if run(context.Background(), os.Args[1:], os.Getenv) != nil {
		fmt.Fprintln(os.Stderr, "identity service operation failed")
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "identity_service_operation_complete")
}
