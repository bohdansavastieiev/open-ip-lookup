package update

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/dataset"
	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
)

type SyncEvent struct {
	Scope        SyncScope
	Available    []source.ID
	Refreshed    []source.ID
	Failed       []source.ID
	Outdated     []source.ID
	Stale        []source.ID
	RetryPending bool
}

type SyncScope string

const (
	SyncScopeStartup SyncScope = "startup"
	SyncScopeFull    SyncScope = "full"
	SyncScopePartial SyncScope = "partial"
)

var errUnsupportedSourceUpdate = errors.New("unsupported source update")

// rollingMergeFunc folds a raw download into a rolling local "<ip>\t<YYYY-MM-DD>" file and reports
// whether a corrupt existing history had to be rebuilt.
type rollingMergeFunc func(rawPath, existingPath, outPath string, now time.Time) (bool, error)

var rollingMergers = map[source.ID]rollingMergeFunc{
	source.MonosansProxyList: dataset.MergeMonosansProxies,
	source.CINSArmy:          dataset.MergeCINSArmy,
}

func (u *Updater) updateSources(
	ctx context.Context,
	scope SyncScope,
	sourceIDs []source.ID,
	s *state,
	retryDelays []time.Duration,
) (SyncEvent, error) {
	startedAt := time.Now()
	sourceIDs = filterByMinFetchInterval(sourceIDs, s.Sources, startedAt.UTC())
	if len(sourceIDs) > 0 {
		u.logger.Debug(
			"source sync started",
			slog.String("scope", string(scope)),
			slog.Int("sources", len(sourceIDs)),
		)
	}
	var refreshed []source.ID
	var failed []source.ID
	var outdated []source.ID
	var stale []source.ID
	sourceDataDir := u.sourceDataDir
	tx := newStorageTxn(sourceDataDir)

	results, err := u.refreshSources(ctx, sourceIDs, s.Sources, retryDelays)
	if err != nil {
		return SyncEvent{}, err
	}
	defer cleanupRefreshTemps(results)

	for _, result := range results {
		id := result.id
		definition := result.definition
		if result.update.changed {
			artifactPath := result.update.tempPath
			if merge, ok := rollingMergers[id]; ok {
				var historyReset bool
				artifactPath, historyReset, err = mergeRollingDownload(
					merge, sourceDataDir, definition, result.update,
				)
				if err != nil {
					return SyncEvent{}, errors.Join(err, tx.rollback())
				}
				if historyReset {
					u.logger.Warn(
						"corrupt rolling history rebuilt from fresh download",
						slog.String("source", string(id)),
					)
				}
			}
			if err := tx.promoteArtifact(definition, artifactPath); err != nil {
				return SyncEvent{}, errors.Join(err, tx.rollback())
			}
			refreshed = append(refreshed, id)
			u.logger.Debug("source promoted", slog.String("source", string(id)))
		}

		s.Sources[id] = result.update.state
		if result.update.success {
			if markStaleIfUnchanged(id, definition, s.Sources) {
				stale = append(stale, id)
				u.logger.Warn(
					"source stopped updating",
					slog.String("source", string(id)),
					slog.Time("last_changed_at", s.Sources[id].LastChangedAt),
				)
			}
			continue
		}

		failed = append(failed, id)
		outdatedNow, err := u.markOutdatedIfExpired(id, definition, s.Sources, tx)
		if err != nil {
			return SyncEvent{}, errors.Join(err, tx.rollback())
		}
		st := s.Sources[id]
		available := st.HasLocalArtifact && st.MarkedOutdatedAt.IsZero()
		u.logger.Info(
			"source failure recorded",
			slog.String("source", string(id)),
			slog.Bool("retryable", result.update.retryable),
			slog.Bool("available", available),
			slog.Bool("outdated", outdatedNow),
		)
		if outdatedNow {
			outdated = append(outdated, id)
			u.logger.Info("source marked outdated", slog.String("source", string(id)))
		}
	}

	retryNeededAfter := len(u.refreshableFailedSourceIDs(s.Sources)) > 0
	syncedAt := time.Now()
	u.updateSyncSchedule(scope, startedAt.UTC(), syncedAt.UTC(), retryNeededAfter, &s.SyncSchedule)
	retryPending := !s.SyncSchedule.NextRetrySyncAt.IsZero()

	if err := s.saveStateJSON(stateFilePath(sourceDataDir)); err != nil {
		return SyncEvent{}, errors.Join(err, tx.rollback())
	}
	if err := tx.finalize(); err != nil {
		u.logger.Warn("cleanup rollback artifacts failed", slog.Any("err", err))
	}
	completedAt := time.Now()
	status := "completed"
	if len(sourceIDs) == 0 {
		status = "skipped"
	}
	u.logger.Info(
		"source sync completed",
		slog.String("scope", string(scope)),
		slog.String("status", status),
		slog.Duration("duration", completedAt.Sub(startedAt)),
		slog.Int("available", len(availableSourceIDs(u.cfg.Enabled, s.Sources))),
		slog.Int("refreshed", len(refreshed)),
		slog.Int("failed", len(failed)),
		slog.Int("outdated", len(outdated)),
		slog.Int("stale", len(stale)),
		slog.Bool("retry_pending", retryPending),
	)

	return SyncEvent{
		Scope:        scope,
		Available:    availableSourceIDs(u.cfg.Enabled, s.Sources),
		Refreshed:    refreshed,
		Failed:       failed,
		Outdated:     outdated,
		Stale:        stale,
		RetryPending: retryPending,
	}, nil
}

// mergeRollingDownload folds the download into the rolling local file and returns the merged file to
// promote in its place. The download stays in place for cleanupRefreshTemps, and its hash and ETag stay
// the source state, so an unchanged upstream list does not refresh last-seen days.
func mergeRollingDownload(
	merge rollingMergeFunc,
	dataDir string,
	definition source.Definition,
	update sourceUpdateResult,
) (string, bool, error) {
	mergedPath := update.tempPath + ".merged"
	existingPath := sourceLocalPath(dataDir, definition.LocalBaseName)
	historyReset, err := merge(update.tempPath, existingPath, mergedPath, update.state.LastDownloadedAt)
	if err != nil {
		_ = os.Remove(mergedPath)
		return "", false, fmt.Errorf("merge source %q: %w", definition.ID, err)
	}
	return mergedPath, historyReset, nil
}

func validateSourceUpdateSupported(definition source.Definition) error {
	switch definition.AuthKind {
	case source.AuthKindNone:
		if definition.ArtifactKind == source.ArtifactKindDirectFile ||
			definition.ArtifactKind == source.ArtifactKindTarGzDir {
			return nil
		}
	case source.AuthKindMaxMind:
		if definition.ArtifactKind == source.ArtifactKindTarGzFile {
			return nil
		}
	}

	return fmt.Errorf("%w: %q", errUnsupportedSourceUpdate, definition.ID)
}

func validateEnabledSourceUpdates(enabled []source.ID) error {
	for _, id := range enabled {
		if err := validateSourceUpdateSupported(source.DefinitionFor(id)); err != nil {
			return err
		}
	}
	return nil
}

func filterByMinFetchInterval(
	sourceIDs []source.ID,
	sources map[source.ID]sourceState,
	now time.Time,
) []source.ID {
	var due []source.ID
	for _, id := range sourceIDs {
		if minInterval, ok := source.DefinitionFor(id).MinFetchInterval(); ok {
			st := sources[id]
			if !st.LastCheckedAt.IsZero() && now.Sub(st.LastCheckedAt) < minInterval {
				continue
			}
		}
		due = append(due, id)
	}
	return due
}

func (u *Updater) refreshableFailedSourceIDs(sources map[source.ID]sourceState) []source.ID {
	var ids []source.ID
	for _, id := range u.cfg.Enabled {
		st, ok := sources[id]
		if ok && hasRefreshableFailure(st) {
			ids = append(ids, id)
		}
	}
	return ids
}

func hasRefreshableFailure(state sourceState) bool {
	return state.RetryableFailure &&
		len(state.ConsecutiveErrors) > 0 &&
		state.MarkedOutdatedAt.IsZero()
}

func (u *Updater) markOutdatedIfExpired(
	id source.ID,
	definition source.Definition,
	sources map[source.ID]sourceState,
	tx *storageTxn,
) (bool, error) {
	st := sources[id]
	// The dataset cannot load without a required source, so its last copy is kept even when stale.
	if !st.HasLocalArtifact || !st.MarkedOutdatedAt.IsZero() || dataset.RequiresSource(id) {
		return false, nil
	}
	interval, ok := definition.OutdatedInterval()
	if !ok || !sourceFailureExpired(st, interval) {
		return false, nil
	}

	if err := tx.removeArtifact(definition); err != nil {
		return false, err
	}

	st.HasLocalArtifact = false
	st.MarkedOutdatedAt = st.LastCheckedAt
	st.RetryableFailure = false
	sources[id] = st
	return true, nil
}

// markStaleIfUnchanged reports a successfully checked source once its content has not changed for
// longer than its stale interval. The source stays available, since its data is still the latest.
func markStaleIfUnchanged(
	id source.ID,
	definition source.Definition,
	sources map[source.ID]sourceState,
) bool {
	st := sources[id]
	interval, ok := definition.StaleInterval()
	if !ok || !st.StaleReportedAt.IsZero() || !st.LastCheckedAt.After(st.LastChangedAt.Add(interval)) {
		return false
	}

	st.StaleReportedAt = st.LastCheckedAt
	sources[id] = st
	return true
}

func sourceFailureExpired(st sourceState, interval time.Duration) bool {
	if len(st.ConsecutiveErrors) == 0 {
		return false
	}

	firstFailureAt := st.ConsecutiveErrors[0].FirstHappenedAt
	return !firstFailureAt.IsZero() && st.LastCheckedAt.After(firstFailureAt.Add(interval))
}

func (u *Updater) updateSyncSchedule(
	scope SyncScope,
	startedAt time.Time,
	completedAt time.Time,
	retryNeededAfter bool,
	schedule *syncSchedule,
) {
	interval := u.cfg.FullSync.Interval()
	if scope == SyncScopeStartup {
		*schedule = schedule.newStartupSchedule(
			startedAt,
			completedAt,
			interval,
			retryNeededAfter,
		)
		if retryNeededAfter && schedule.NextRetrySyncAt.IsZero() {
			schedule.scheduleFirstRetryAfter(completedAt)
		}
		return
	}
	*schedule = schedule.newSchedule(startedAt, interval, retryNeededAfter)
	if scope != SyncScopeFull && retryNeededAfter && schedule.NextRetrySyncAt.IsZero() {
		schedule.scheduleFirstRetryAfter(completedAt)
	}
}
