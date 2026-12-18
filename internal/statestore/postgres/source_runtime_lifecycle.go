package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourcehealth"
)

func sourceRuntimeLifecycleKeys() []string {
	return append([]string(nil), sourcehealth.LifecycleConfigKeys...)
}

// UpdateSourceRuntimeLifecycle sets and clears lifecycle config keys in place.
// Only keys in sourcehealth.LifecycleConfigKeys may change; the rest of the
// runtime, including checkpoint progress, is left untouched.
func (s *Store) UpdateSourceRuntimeLifecycle(ctx context.Context, runtimeID string, update ports.SourceRuntimeLifecycleUpdate) (*cerebrov1.SourceRuntime, error) {
	id := strings.TrimSpace(runtimeID)
	if id == "" {
		return nil, errors.New("source runtime id is required")
	}
	if s == nil || s.db == nil {
		return nil, errors.New("postgres is not configured")
	}
	set := map[string]string{}
	for key, value := range update.Set {
		if !sourcehealth.LifecycleConfigKey(key) {
			return nil, fmt.Errorf("source runtime lifecycle key %q is not supported", key)
		}
		set[strings.TrimSpace(key)] = value
	}
	unset := make([]string, 0, len(update.Unset))
	for _, key := range update.Unset {
		if !sourcehealth.LifecycleConfigKey(key) {
			return nil, fmt.Errorf("source runtime lifecycle key %q is not supported", key)
		}
		unset = append(unset, strings.TrimSpace(key))
	}
	encodedSet, err := json.Marshal(set)
	if err != nil {
		return nil, fmt.Errorf("encode source runtime lifecycle update: %w", err)
	}
	if err := s.ensureSourceRuntimeTable(ctx); err != nil {
		return nil, err
	}
	var payload string
	err = s.db.QueryRowContext(ctx, `
UPDATE source_runtimes
SET runtime_json = jsonb_set(
      runtime_json,
      '{config}',
      (COALESCE(runtime_json->'config', '{}'::jsonb) - $3::text[]) || $2::jsonb,
      true
    ),
    updated_at = NOW()
WHERE id = $1
RETURNING runtime_json::text`, id, string(encodedSet), unset).Scan(&payload)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ports.ErrSourceRuntimeNotFound, id)
		}
		return nil, fmt.Errorf("update source runtime lifecycle %q: %w", id, err)
	}
	runtime := &cerebrov1.SourceRuntime{}
	if err := protojson.Unmarshal([]byte(payload), runtime); err != nil {
		return nil, fmt.Errorf("decode source runtime %q: %w", id, err)
	}
	return runtime, nil
}

// DeleteSourceRuntime removes one runtime definition and its retry schedule.
// A runtime whose sync lease is live is refused with ErrSourceRuntimeLeased so
// an in-flight sync cannot commit a page after the row is gone.
func (s *Store) DeleteSourceRuntime(ctx context.Context, runtimeID string) error {
	id := strings.TrimSpace(runtimeID)
	if id == "" {
		return errors.New("source runtime id is required")
	}
	if s == nil || s.db == nil {
		return errors.New("postgres is not configured")
	}
	if err := s.ensureSourceRuntimeTable(ctx); err != nil {
		return err
	}
	if err := s.ensureSourceRuntimeSyncScheduleTables(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin source runtime delete: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var leased bool
	if err := tx.QueryRowContext(ctx, `
SELECT lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL AND lease_expires_at > NOW()
FROM source_runtimes
WHERE id = $1
FOR UPDATE`, id).Scan(&leased); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ports.ErrSourceRuntimeNotFound, id)
		}
		return fmt.Errorf("lock source runtime %q: %w", id, err)
	}
	if leased {
		return fmt.Errorf("%w: %s", ports.ErrSourceRuntimeLeased, id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM source_runtimes WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete source runtime %q: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM source_runtime_sync_schedules WHERE runtime_id = $1`, id); err != nil {
		return fmt.Errorf("delete source runtime sync schedule %q: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit source runtime delete %q: %w", id, err)
	}
	return nil
}
