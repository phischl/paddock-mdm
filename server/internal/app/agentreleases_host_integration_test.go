package app_test

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"aead.dev/minisign"
	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/releasesig"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// hostFiles are the signed files of a release as the offline signing step produces them (plan M7b §6.4).
func (h releaseHarness) hostFiles(version string) ([]app.HostArtifact, []app.HostPackage) {
	bin := []byte("paddockd " + version)
	deb := releaseDeb(agentrelease.PackageAgent, version, "amd64", "paddock-agent deb "+version)
	return []app.HostArtifact{{Arch: "amd64", Binary: bin,
			Minisig: minisign.SignWithComments(h.priv, bin, releasesig.Comment(version, "amd64"), "")}},
		[]app.HostPackage{{Name: agentrelease.PackageAgent, Arch: "amd64", Deb: deb,
			Minisig: minisign.SignWithComments(h.priv, deb, releasesig.Comment(version, "amd64"), "")}}
}

// hostFleetd is fleetd 1.48.0 for amd64 signed with the agent release key and the trusted comment comment.
func (h releaseHarness) hostFleetd(comment string) app.HostPackage {
	deb := releaseDeb(agentrelease.PackageFleetd, "1.48.0", "amd64", "fleet-osquery deb 1.48.0")
	return app.HostPackage{Name: agentrelease.PackageFleetd, PackageVersion: "1.48.0", Arch: "amd64", Deb: deb,
		Minisig: minisign.SignWithComments(h.priv, deb, comment, "")}
}

// hostRevoke is paddock-revoke of release version for amd64 signed with key and the trusted comment comment.
func (h releaseHarness) hostRevoke(key minisign.PrivateKey, version, comment string) app.HostPackage {
	deb := releaseDeb(agentrelease.PackageRevoke, version, "amd64", "paddock-revoke deb")
	return app.HostPackage{Name: agentrelease.PackageRevoke, Arch: "amd64", Deb: deb, Minisig: minisign.SignWithComments(key, deb, comment, "")}
}

// TestAgentReleasePublishFromHostRevoke holds ADR 0043 amendment 2026-11-11 c for the host command (PDK-1004):
// paddock-revoke signed with the revocation release key and the comment of its release is published.
func TestAgentReleasePublishFromHostRevoke(t *testing.T) {
	h := newReleaseHarness(t, false)
	ctx := httpx.WithRequestID(context.Background(), uuid.NewString())
	v := uniqueVersion()
	arts, pkgs := h.hostFiles(v)
	revoke := h.hostRevoke(h.revokePriv, v, releasesig.Comment(v, "amd64"))
	d, err := h.releases.PublishFromHost(ctx, v, arts, append(pkgs, revoke))
	if err != nil {
		t.Fatal(err)
	}
	key := agentrelease.PackageObjectKey(v, agentrelease.PackageRevoke, "", "amd64")
	if len(d.Packages) != 2 || string(h.store.puts[key]) != string(revoke.Deb) {
		t.Fatalf("paddock-revoke not published: %+v", d.Packages)
	}
}

// TestAgentReleasePublishFromHostFleetd holds ADR 0043 amendment 2026-11-11 c for the host command: fleetd signed with
// the comment of the release it is stored under, not of its fleetd version, is published.
func TestAgentReleasePublishFromHostFleetd(t *testing.T) {
	h := newReleaseHarness(t, false)
	ctx := httpx.WithRequestID(context.Background(), uuid.NewString())
	v := uniqueVersion()
	arts, pkgs := h.hostFiles(v)
	fleetd := h.hostFleetd(releasesig.Comment(v, "amd64"))
	d, err := h.releases.PublishFromHost(ctx, v, arts, append(pkgs, fleetd))
	if err != nil {
		t.Fatal(err)
	}
	key := agentrelease.PackageObjectKey(v, agentrelease.PackageFleetd, "1.48.0", "amd64")
	if len(d.Packages) != 2 || string(h.store.puts[key]) != string(fleetd.Deb) {
		t.Fatalf("fleetd not published: %+v", d.Packages)
	}
}

// TestAgentReleasePublishFromHost: the host command publishes through the API's use cases with their audit events
// and the system actor of the host commands (plan M7b decision 31).
func TestAgentReleasePublishFromHost(t *testing.T) {
	h := newReleaseHarness(t, false)
	corr := "host-" + uuid.NewString()
	ctx := httpx.WithRequestID(context.Background(), corr)
	v := uniqueVersion()
	arts, pkgs := h.hostFiles(v)

	d, err := h.releases.PublishFromHost(ctx, v, arts, pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if d.Release.Status != agentrelease.StatusPublished || len(d.Artifacts) != 1 || len(d.Packages) != 1 {
		t.Fatalf("release %+v, %d artifacts, %d packages", d.Release, len(d.Artifacts), len(d.Packages))
	}
	if _, ok := h.store.puts[agentrelease.ObjectKey(v, "amd64")]; !ok {
		t.Error("the binary was not stored")
	}
	for code, want := range map[string]int{
		"agent_release.created": 1, "agent_release.artifact_uploaded": 2, "agent_release.published": 1,
	} {
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE correlation_id = $1 AND code = $2
			AND outcome = 'success' AND actor->>'type' = 'system' AND actor->>'display' = 'paddock-server admin'`,
			corr, code); n != want {
			t.Errorf("%d %s events of the host actor, want %d", n, code, want)
		}
	}

	if _, err := h.releases.PublishFromHost(ctx, v, arts, pkgs); !errors.Is(err, problem.InvalidState) {
		t.Errorf("publishing %s again: %v, want invalid_state (already published)", v, err)
	}
}

// TestAgentReleasePublishFromHostRefusesBadSignatures: a file signed with another key or a binary or package signed
// for another release or arch (ADR 0043 amendments 2026-11-11 b and c), also paddock-revoke (PDK-1004), creates nothing
// and stores nothing.
func TestAgentReleasePublishFromHostRefusesBadSignatures(t *testing.T) {
	h := newReleaseHarness(t, false)
	_, otherKey, err := minisign.GenerateEdDSAKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := httpx.WithRequestID(context.Background(), uuid.NewString())
	for name, tamper := range map[string]func(v string, arts []app.HostArtifact, pkgs []app.HostPackage){
		"package signed with another key": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[0].Minisig = minisign.Sign(otherKey, pkgs[0].Deb)
		},
		"binary signed with another key": func(v string, arts []app.HostArtifact, _ []app.HostPackage) {
			arts[0].Minisig = minisign.SignWithComments(otherKey, arts[0].Binary, releasesig.Comment(v, "amd64"), "")
		},
		"binary signed for another release": func(_ string, arts []app.HostArtifact, _ []app.HostPackage) {
			arts[0].Minisig = minisign.SignWithComments(h.priv, arts[0].Binary, releasesig.Comment("9.9.9", "amd64"), "")
		},
		"package signed for another release": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[0].Minisig = minisign.SignWithComments(h.priv, pkgs[0].Deb, releasesig.Comment("0.0.1", "amd64"), "")
		},
		"package signed for another arch": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[0].Minisig = minisign.SignWithComments(h.priv, pkgs[0].Deb, releasesig.Comment(v, "arm64"), "")
		},
		"package signed without a release comment": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[0].Minisig = minisign.Sign(h.priv, pkgs[0].Deb)
		},
		"package signed with a garbled comment": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[0].Minisig = minisign.SignWithComments(h.priv, pkgs[0].Deb, "paddock-agent "+v+" amd64", "")
		},
		"fleetd signed for another release": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[1] = h.hostFleetd(releasesig.Comment("0.0.1", "amd64"))
		},
		"fleetd signed with the comment of its fleetd version": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[1] = h.hostFleetd(releasesig.Comment("1.48.0", "amd64"))
		},
		"fleetd signed for another arch": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[1] = h.hostFleetd(releasesig.Comment(v, "arm64"))
		},
		"fleetd signed without a release comment": func(_ string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[1] = h.hostFleetd("fleet-osquery 1.48.0 amd64")
		},
		"paddock-revoke signed with the agent release key": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[2] = h.hostRevoke(h.priv, v, releasesig.Comment(v, "amd64"))
		},
		"paddock-revoke signed for another release": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[2] = h.hostRevoke(h.revokePriv, v, releasesig.Comment("0.0.1", "amd64"))
		},
		"paddock-revoke signed for another arch": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[2] = h.hostRevoke(h.revokePriv, v, releasesig.Comment(v, "arm64"))
		},
		"paddock-revoke signed without a release comment": func(v string, _ []app.HostArtifact, pkgs []app.HostPackage) {
			pkgs[2] = h.hostRevoke(h.revokePriv, v, "paddock-revoke "+v+" amd64")
		},
	} {
		v := uniqueVersion()
		arts, pkgs := h.hostFiles(v)
		pkgs = append(pkgs, h.hostFleetd(releasesig.Comment(v, "amd64")), h.hostRevoke(h.revokePriv, v, releasesig.Comment(v, "amd64")))
		tamper(v, arts, pkgs)
		before := len(h.store.puts)
		_, err := h.releases.PublishFromHost(ctx, v, arts, pkgs)
		if err == nil {
			t.Errorf("%s: published", name)
		}
		if strings.Contains(name, "comment") || strings.Contains(name, "another release") || strings.Contains(name, "another arch") {
			if problem.From(err).Code != problem.ReleaseSignatureMismatch.Code {
				t.Errorf("%s: err = %v, want release_signature_mismatch", name, err)
			}
		}
		if n := countRows(t, h.super, "SELECT count(*) FROM agent_release WHERE version = $1", v); n != 0 {
			t.Errorf("%s: the release was created", name)
		}
		if len(h.store.puts) != before {
			t.Errorf("%s: a file was stored", name)
		}
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE target->>'id' = $1`, v); n != 1 {
			t.Errorf("%s: %d audit events of %s, want exactly the failed upload", name, n, v)
		}
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE target->>'id' = $1
			AND code = 'agent_release.artifact_uploaded' AND outcome = 'failure'
			AND actor->>'type' = 'system' AND actor->>'display' = 'paddock-server admin'`, v); n != 1 {
			t.Errorf("%s: no failed agent_release.artifact_uploaded event of the host actor", name)
		}
	}
}

// TestAgentReleasePublishFromHostRefusesControlMismatch holds plan M19 D6 for the host command: a correctly signed
// package whose control file names another package, version or architecture creates nothing and stores nothing.
func TestAgentReleasePublishFromHostRefusesControlMismatch(t *testing.T) {
	h := newReleaseHarness(t, false)
	ctx := httpx.WithRequestID(context.Background(), uuid.NewString())
	signed := func(name, packageVersion, arch string, deb []byte, v string) app.HostPackage {
		key := h.priv
		if name == agentrelease.PackageRevoke {
			key = h.revokePriv
		}
		return app.HostPackage{Name: name, PackageVersion: packageVersion, Arch: arch, Deb: deb,
			Minisig: minisign.SignWithComments(key, deb, releasesig.Comment(v, arch), "")}
	}
	for name, c := range map[string]struct {
		pkg  func(v string) app.HostPackage
		want *problem.Error
	}{
		"supervisor as agent": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageAgent, "", "amd64", releaseDeb(agentrelease.PackageSupervisor, v, "amd64", "s"), v)
		}, problem.PackageNameMismatch},
		"agent as paddock-revoke": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageRevoke, "", "amd64", releaseDeb(agentrelease.PackageAgent, v, "amd64", "a"), v)
		}, problem.PackageNameMismatch},
		"package of an older release": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageSupervisor, "", "amd64", releaseDeb(agentrelease.PackageSupervisor, "0.0.1", "amd64", "s"), v)
		}, problem.PackageVersionMismatch},
		"fleetd under another package_version": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageFleetd, "1.49.0", "amd64", releaseDeb(agentrelease.PackageFleetd, "1.48.0", "amd64", "f"), v)
		}, problem.PackageVersionMismatch},
		"arm64 build as amd64": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageSupervisor, "", "amd64", releaseDeb(agentrelease.PackageSupervisor, v, "arm64", "s"), v)
		}, problem.PackageArchMismatch},
		"xz control archive": {func(v string) app.HostPackage {
			return signed(agentrelease.PackageSupervisor, "", "amd64", xzControlDeb(), v)
		}, problem.UnsupportedControlCompression},
	} {
		v := uniqueVersion()
		arts, pkgs := h.hostFiles(v)
		before := len(h.store.puts)
		_, err := h.releases.PublishFromHost(ctx, v, arts, append(pkgs, c.pkg(v)))
		if problem.From(err).Code != c.want.Code {
			t.Errorf("%s: err = %v, want %s", name, err, c.want.Code)
		}
		if n := countRows(t, h.super, "SELECT count(*) FROM agent_release WHERE version = $1", v); n != 0 {
			t.Errorf("%s: the release was created", name)
		}
		if len(h.store.puts) != before {
			t.Errorf("%s: a file was stored", name)
		}
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE target->>'id' = $1
			AND code = 'agent_release.artifact_uploaded' AND outcome = 'failure' AND error_code = $2`, v, c.want.Code); n != 1 {
			t.Errorf("%s: no failed agent_release.artifact_uploaded event with %s", name, c.want.Code)
		}
	}
}

// TestAgentReleasePublishFromHostAuditsRefusedCreation: an invalid version and a release without a binary are refused
// with exactly one failed agent_release.created event of the host actor, as the API records an invalid version.
func TestAgentReleasePublishFromHostAuditsRefusedCreation(t *testing.T) {
	h := newReleaseHarness(t, false)
	ctx := httpx.WithRequestID(context.Background(), uuid.NewString())
	for name, tc := range map[string]struct {
		version string
		noBin   bool
	}{
		"invalid version": {version: "not a version " + uuid.NewString()},
		"no agent binary": {version: uniqueVersion(), noBin: true},
	} {
		arts, pkgs := h.hostFiles(tc.version)
		if tc.noBin {
			arts = nil
		}
		if _, err := h.releases.PublishFromHost(ctx, tc.version, arts, pkgs); !errors.Is(err, problem.InvalidRequest) {
			t.Errorf("%s: %v, want invalid_request", name, err)
		}
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE target->>'id' = $1`, tc.version); n != 1 {
			t.Errorf("%s: %d audit events, want exactly the failed creation", name, n)
		}
		if n := countRows(t, h.super, `SELECT count(*) FROM action WHERE target->>'id' = $1
			AND code = 'agent_release.created' AND outcome = 'failure' AND params->>'version' = $1
			AND actor->>'type' = 'system' AND actor->>'display' = 'paddock-server admin'`, tc.version); n != 1 {
			t.Errorf("%s: no failed agent_release.created event of the host actor", name)
		}
	}
}

// TestAgentRolloutFromHost: the host commands start and halt a rollout with the API's validation and problem codes and
// one audit event per attempt of the host actor (ADR 0034 amendment 2026-10-26).
func TestAgentRolloutFromHost(t *testing.T) {
	h := newReleaseHarness(t, false)
	h.haltAll(t)
	t.Cleanup(func() { h.haltAll(t) })
	corr := "host-" + uuid.NewString()
	ctx := httpx.WithRequestID(context.Background(), corr)
	hostEvents := func(code, outcome string) int {
		t.Helper()
		return countRows(t, h.super, `SELECT count(*) FROM action WHERE correlation_id = $1 AND code = $2 AND outcome = $3
			AND actor->>'type' = 'system' AND actor->>'display' = 'paddock-server admin'`, corr, code, outcome)
	}

	draft := uniqueVersion()
	if _, err := h.releases.Create(platformAdmin(), draft); err != nil {
		t.Fatal(err)
	}
	_, err := h.releases.StartRolloutFromHost(ctx, draft, app.RolloutOptions{})
	expectProblem(t, err, problem.InvalidState)
	v := h.published(t)
	_, err = h.releases.StartRolloutFromHost(ctx, v, app.RolloutOptions{Waves: []int{50, 10}})
	expectProblem(t, err, problem.InvalidRequest)
	if n := hostEvents("agent_rollout.started", "failure"); n != 2 {
		t.Errorf("%d failed agent_rollout.started events of the host actor, want 2", n)
	}

	r, err := h.releases.StartRolloutFromHost(ctx, v, app.RolloutOptions{})
	if err != nil || r.Status != agentrelease.RolloutRunning || len(r.Waves) != len(agentrelease.DefaultWaves) ||
		r.StartedBy != "paddock-server admin" {
		t.Fatalf("start: %+v, %v", r, err)
	}
	if n := hostEvents("agent_rollout.started", "success"); n != 1 {
		t.Errorf("%d agent_rollout.started events of the host actor, want 1", n)
	}
	_, err = h.releases.StartRolloutFromHost(ctx, v, app.RolloutOptions{})
	expectProblem(t, err, problem.AlreadyExists)
	_, err = h.releases.StartRolloutFromHost(ctx, h.published(t), app.RolloutOptions{})
	expectProblem(t, err, problem.InvalidState)

	if r, err := h.releases.HaltFromHost(ctx, v); err != nil || r.Status != agentrelease.RolloutHalted || r.HaltedReason == nil {
		t.Fatalf("halt: %+v, %v", r, err)
	}
	if n := hostEvents("agent_rollout.halted", "success"); n != 1 {
		t.Errorf("%d agent_rollout.halted events of the host actor, want 1", n)
	}
	_, err = h.releases.HaltFromHost(ctx, v)
	expectProblem(t, err, problem.InvalidState)

	// Resume only continues a started and halted rollout (PDK-452).
	_, err = h.releases.ResumeFromHost(ctx, h.published(t))
	expectProblem(t, err, problem.NotFound)
	r, err = h.releases.ResumeFromHost(ctx, v)
	if err != nil || r.Status != agentrelease.RolloutRunning || r.HaltedReason != nil || r.CurrentWaveIndex != 0 {
		t.Fatalf("resume: %+v, %v", r, err)
	}
	if n := hostEvents("agent_rollout.resumed", "success"); n != 1 {
		t.Errorf("%d agent_rollout.resumed events of the host actor, want 1", n)
	}
	_, err = h.releases.ResumeFromHost(ctx, v)
	expectProblem(t, err, problem.InvalidState)
	if n := hostEvents("agent_rollout.resumed", "failure"); n != 2 {
		t.Errorf("%d failed agent_rollout.resumed events of the host actor, want 2", n)
	}
}
