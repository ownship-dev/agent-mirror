package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

var keepFlagRe = regexp.MustCompile(`^--keep-(last|hourly|daily|weekly|monthly|yearly)$`)

func validKeep(args []string) error {
	if len(args) == 0 || len(args)%2 != 0 {
		return fmt.Errorf("a retention must keep something")
	}
	for i := 0; i < len(args); i += 2 {
		n, err := strconv.Atoi(args[i+1])
		if !keepFlagRe.MatchString(args[i]) || err != nil || n < 1 || n > 10000 {
			return fmt.Errorf("invalid retention %s %s", args[i], args[i+1])
		}
	}
	return nil
}

func repoOf(job *agentv1.BackupJob) *agentv1.BackupRepo {
	switch op := job.GetOp().(type) {
	case *agentv1.BackupJob_Init:
		return op.Init.GetRepo()
	case *agentv1.BackupJob_Take:
		return op.Take.GetRepo()
	case *agentv1.BackupJob_Copy:
		return op.Copy.GetTo()
	case *agentv1.BackupJob_Forget:
		return op.Forget.GetRepo()
	case *agentv1.BackupJob_Check:
		return op.Check.GetRepo()
	case *agentv1.BackupJob_Restore:
		return op.Restore.GetRepo()
	case *agentv1.BackupJob_Verify:
		return op.Verify.GetRepo()
	}
	return nil
}

// Handle runs one job and always answers; one job at a time per repository.
func (m *Manager) Handle(ctx context.Context, job *agentv1.BackupJob) *agentv1.BackupJobResult {
	res := &agentv1.BackupJobResult{JobId: job.GetJobId()}
	repo := repoOf(job)
	if repo == nil {
		res.Error = "the job names no repository"
		return res
	}
	unlock := Lock(repo.GetId())
	defer unlock()
	snap, detail, err := m.run(ctx, job, repo)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Ok = true
	res.SnapshotId, res.BytesTotal, res.BytesAdded, res.Files = snap.ID, snap.BytesTotal, snap.BytesAdded, snap.N
	if detail != nil {
		b, _ := json.Marshal(detail)
		res.DetailJson = string(b)
	}
	return res
}

func (m *Manager) run(ctx context.Context, job *agentv1.BackupJob, repo *agentv1.BackupRepo) (Snapshot, map[string]any, error) {
	if _, ok := job.GetOp().(*agentv1.BackupJob_Copy); ok {
		return Snapshot{}, nil, fmt.Errorf("copies run as a take to each destination")
	}
	if repo.GetPbs() != nil {
		return m.runPBS(ctx, job, repo)
	}
	r, err := m.restic(ctx)
	if err != nil {
		return Snapshot{}, nil, err
	}
	opened, err := m.Opener.Open(ctx, repo)
	if err != nil {
		return Snapshot{}, nil, err
	}
	defer opened.Close()
	switch op := job.GetOp().(type) {
	case *agentv1.BackupJob_Init:
		if err := initRepo(ctx, r, opened); err != nil {
			return Snapshot{}, nil, err
		}
		return Snapshot{}, map[string]any{"location": opened.URL}, nil
	case *agentv1.BackupJob_Take:
		snap, err := m.withHooks(ctx, op.Take, func() (Snapshot, error) {
			s, err := m.Take(ctx, opened, op.Take.GetSource(), op.Take.GetTags())
			if err == ErrRepoMissing {
				if err := initRepo(ctx, r, opened); err != nil {
					return Snapshot{}, err
				}
				s, err = m.Take(ctx, opened, op.Take.GetSource(), op.Take.GetTags())
			}
			return s, err
		})
		return snap, nil, err
	case *agentv1.BackupJob_Forget:
		if err := validKeep(op.Forget.GetKeepArgs()); err != nil {
			return Snapshot{}, nil, err
		}
		if len(op.Forget.GetTags()) == 0 {
			return Snapshot{}, nil, fmt.Errorf("a forget names the source's tags")
		}
		args := []string{"forget", "--json", "--host", "ownship", "--group-by", "tags"}
		for _, t := range op.Forget.GetTags() {
			if !tagRe.MatchString(t) {
				return Snapshot{}, nil, fmt.Errorf("invalid tag")
			}
			args = append(args, "--tag", t)
		}
		args = append(args, op.Forget.GetKeepArgs()...)
		out, err := r.Run(ctx, opened, nil, args...)
		if err != nil {
			return Snapshot{}, nil, err
		}
		detail, err := forgetResult(out)
		if err != nil {
			return Snapshot{}, nil, err
		}
		// A prune of its own: with --json, forget --prune mixes prune's text into the JSON.
		if op.Forget.GetPrune() {
			if _, err := r.Run(ctx, opened, nil, "prune"); err != nil {
				return Snapshot{}, detail, err
			}
		}
		return Snapshot{}, detail, nil
	case *agentv1.BackupJob_Check:
		args := []string{"check"}
		if p := op.Check.GetReadDataPercent(); p > 0 && p <= 100 {
			args = append(args, "--read-data-subset", strconv.Itoa(int(p))+"%")
		}
		out, err := r.Run(ctx, opened, nil, args...)
		if err != nil {
			return Snapshot{}, nil, err
		}
		return Snapshot{}, map[string]any{"summary": lastLine(string(out), nil)}, nil
	case *agentv1.BackupJob_Restore:
		rs := op.Restore
		return Snapshot{}, nil, m.Restore(ctx, opened, rs.GetSnapshotId(), rs.GetSource(), rs.GetTarget(), rs.GetInclude(), rs.GetInPlace())
	case *agentv1.BackupJob_Verify:
		detail, err := m.Verify(ctx, opened, op.Verify.GetSnapshotId(), op.Verify.GetSource())
		return Snapshot{}, detail, err
	}
	return Snapshot{}, nil, fmt.Errorf("unsupported backup job")
}

func initRepo(ctx context.Context, r *Restic, repo Repo) error {
	_, err := r.Run(ctx, repo, nil, "init")
	if err != nil && strings.Contains(err.Error(), "already") {
		return nil
	}
	return err
}

// withHooks runs pre, the take, then post whatever happened; a failing pre cancels the take.
func (m *Manager) withHooks(ctx context.Context, t *agentv1.BackupTake, take func() (Snapshot, error)) (Snapshot, error) {
	if err := m.runHook(ctx, t.GetPre()); err != nil {
		_ = m.runHook(context.WithoutCancel(ctx), t.GetPost())
		return Snapshot{}, fmt.Errorf("pre-backup %w", err)
	}
	snap, err := take()
	if perr := m.runHook(context.WithoutCancel(ctx), t.GetPost()); perr != nil && err == nil {
		err = fmt.Errorf("post-backup %w", perr)
	}
	return snap, err
}

func (m *Manager) runPBS(ctx context.Context, job *agentv1.BackupJob, repo *agentv1.BackupRepo) (Snapshot, map[string]any, error) {
	switch op := job.GetOp().(type) {
	case *agentv1.BackupJob_Init, *agentv1.BackupJob_Check:
		return Snapshot{}, nil, m.pbsCheck(ctx, repo)
	case *agentv1.BackupJob_Take:
		tag := ""
		if tags := op.Take.GetTags(); len(tags) > 0 {
			tag = tags[0]
		}
		snap, err := m.withHooks(ctx, op.Take, func() (Snapshot, error) {
			return m.pbsTake(ctx, repo, op.Take.GetSource(), tag)
		})
		return snap, nil, err
	case *agentv1.BackupJob_Forget:
		if err := validKeep(op.Forget.GetKeepArgs()); err != nil {
			return Snapshot{}, nil, err
		}
		// For PBS the forget's one tag is the group, such as vm/101.
		if len(op.Forget.GetTags()) != 1 {
			return Snapshot{}, nil, fmt.Errorf("a PBS forget names one group")
		}
		detail, err := m.pbsForget(ctx, repo, op.Forget.GetTags()[0], op.Forget.GetKeepArgs())
		return Snapshot{}, detail, err
	case *agentv1.BackupJob_Restore:
		rs := op.Restore
		return Snapshot{}, nil, m.pbsRestore(ctx, repo, rs.GetSnapshotId(), rs.GetSource(), rs.GetTarget(), rs.GetInclude(), rs.GetInPlace())
	case *agentv1.BackupJob_Verify:
		g := op.Verify.GetSource().GetGuest()
		if g == nil {
			return Snapshot{}, nil, fmt.Errorf("PBS verifies its own chunks; restore tests run for guests")
		}
		if !pbsSnapRe.MatchString(op.Verify.GetSnapshotId()) {
			return Snapshot{}, nil, fmt.Errorf("invalid snapshot id")
		}
		t, done, err := m.PBS.open(repo)
		if err != nil {
			return Snapshot{}, nil, err
		}
		defer done()
		store, err := m.PBS.ensureStorage(ctx, repo.GetId(), t)
		if err != nil {
			return Snapshot{}, nil, err
		}
		detail, err := m.Guests.Verify(ctx, g, store+":backup/"+op.Verify.GetSnapshotId(), nil)
		return Snapshot{}, detail, err
	}
	return Snapshot{}, nil, fmt.Errorf("unsupported backup job")
}

// The control plane marks removed snapshots forgotten from this, so it never guesses restic's buckets.
func forgetResult(out []byte) (map[string]any, error) {
	var groups []struct {
		Keep []struct {
			ID string `json:"id"`
		} `json:"keep"`
		Remove []struct {
			ID string `json:"id"`
		} `json:"remove"`
	}
	if err := json.Unmarshal(out, &groups); err != nil {
		return nil, fmt.Errorf("unreadable forget output: %w", err)
	}
	kept, removed := []string{}, []string{}
	for _, g := range groups {
		for _, s := range g.Keep {
			kept = append(kept, s.ID)
		}
		for _, s := range g.Remove {
			removed = append(removed, s.ID)
		}
	}
	return map[string]any{"kept": kept, "removed": removed}, nil
}
