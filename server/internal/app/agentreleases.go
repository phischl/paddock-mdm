package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"aead.dev/minisign"
	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/releasesig"
	"github.com/phischl/paddock-mdm/server/internal/adapters/githubreleases"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/debcontrol"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/components"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/objectstore"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// ArtifactStore stores agent binaries in the bucket paddock-agent-artifacts (objectstore.Store). Publishing hashes the
// stored objects to compare them with their checksums (PDK-496). A write the store rejected carries
// objectstore.ErrRejected.
type ArtifactStore interface {
	Put(ctx context.Context, key, contentType, cacheControl string, body []byte) error
	SHA256(ctx context.Context, key string) (sum string, found bool, err error)
}

// VerifyRelease checks a minisign signature file over a binary with the configured release public key and returns
// its trusted comment, which the signature covers.
type VerifyRelease func(binary, minisig []byte) (trustedComment string, ok bool)

// NewReleaseVerifier verifies with the release public key pub.
func NewReleaseVerifier(pub minisign.PublicKey) VerifyRelease {
	return func(binary, minisig []byte) (string, bool) {
		var sig minisign.Signature
		if !minisign.Verify(pub, binary, minisig) || sig.UnmarshalText(minisig) != nil {
			return "", false
		}
		return sig.TrustedComment, true
	}
}

// AgentReleases are the platform use cases of agent releases and staged rollouts (plan M2b decisions 19–22).
type AgentReleases struct {
	runner   *ActionRunner
	platform *db.PlatformPool
	store    ArtifactStore
	verify   VerifyRelease
	// verifyRevoke checks the paddock-revoke package with the revocation release key (architecture §12.3).
	verifyRevoke VerifyRelease
	// development allows waves shorter than agentrelease.MinWaveMinutesProduction (PADDOCK_ENV=development).
	development bool
	// storeTimeout and verifyTimeout bound the object store write of an upload and the checksum verification of a
	// publish (agentrelease.UploadStoreTimeout, agentrelease.PublishVerifyTimeout); tests shorten them.
	storeTimeout, verifyTimeout time.Duration
}

// NewAgentReleases creates the use cases. verify checks with the agent release key, verifyRevoke the paddock-revoke
// package with the revocation release key; store, verify and verifyRevoke may be nil in roles that do not upload
// (worker).
func NewAgentReleases(runner *ActionRunner, platform *db.PlatformPool, store ArtifactStore, verify, verifyRevoke VerifyRelease,
	development bool) *AgentReleases {
	return &AgentReleases{runner: runner, platform: platform, store: store, verify: verify, verifyRevoke: verifyRevoke,
		development: development, storeTimeout: agentrelease.UploadStoreTimeout, verifyTimeout: agentrelease.PublishVerifyTimeout}
}

// Privileged actions of agent releases.
var (
	SpecAgentReleaseCreate  = ActionSpec{Code: audit.CodeAgentReleaseCreated, AllowedRoles: RolesPlatform}
	SpecAgentReleaseUpload  = ActionSpec{Code: audit.CodeAgentReleaseArtifactUploaded, AllowedRoles: RolesPlatform}
	SpecAgentReleasePublish = ActionSpec{Code: audit.CodeAgentReleasePublished, AllowedRoles: RolesPlatform}
	SpecAgentRolloutStart   = ActionSpec{Code: audit.CodeAgentRolloutStarted, AllowedRoles: RolesPlatform}
	SpecAgentRolloutHalt    = ActionSpec{Code: audit.CodeAgentRolloutHalted, AllowedRoles: RolesPlatform}
	SpecAgentRolloutResume  = ActionSpec{Code: audit.CodeAgentRolloutResumed, AllowedRoles: RolesPlatform}
)

func releaseTarget(version string) audit.Target {
	return audit.Target{Type: "agent_release", ID: version, Display: version}
}

// List returns one page of releases with their rollout status.
func (a *AgentReleases) List(ctx context.Context, page ListPage, statuses []string) (Listed[pgstore.ListAgentReleasesRow], error) {
	var out Listed[pgstore.ListAgentReleasesRow]
	if _, err := RequirePlatform(ctx); err != nil {
		return out, err
	}
	err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.CountAgentReleases(ctx, pgstore.CountAgentReleasesParams{QPattern: page.QPattern, Statuses: statuses, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count agent releases: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListAgentReleases(ctx, pgstore.ListAgentReleasesParams{
			QPattern: page.QPattern, Statuses: statuses, Sort: page.Sort, SkipRows: page.Offset, MaxRows: page.Limit,
		})
		if err != nil {
			return fmt.Errorf("list agent releases: %w", err)
		}
		return nil
	})
	return out, err
}

// ReleaseDetail is a release with its artifacts, packages and rollout.
type ReleaseDetail struct {
	Release   pgstore.AgentRelease
	Artifacts []pgstore.AgentArtifact
	Packages  []pgstore.AgentPackage
	Rollout   *pgstore.AgentRollout
	Stats     pgstore.AgentRolloutStatsRow // devices in the current wave; failed and updated devices
}

// Get returns a release with artifacts, rollout and its counts.
func (a *AgentReleases) Get(ctx context.Context, version string) (ReleaseDetail, error) {
	if _, err := RequirePlatform(ctx); err != nil {
		return ReleaseDetail{}, err
	}
	return a.get(ctx, version)
}

// get reads a release without a principal check; for Get and the host command.
func (a *AgentReleases) get(ctx context.Context, version string) (ReleaseDetail, error) {
	var d ReleaseDetail
	err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if d.Release, err = q.GetAgentRelease(ctx, version); err != nil {
			return notFound(err)
		}
		if d.Artifacts, err = q.ListAgentArtifacts(ctx, version); err != nil {
			return err
		}
		if d.Packages, err = q.ListAgentPackages(ctx, version); err != nil {
			return err
		}
		r, err := q.GetAgentRollout(ctx, version)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		d.Rollout = &r
		d.Stats, err = q.AgentRolloutStats(ctx, pgstore.AgentRolloutStatsParams{Version: version, Percent: r.Waves[r.CurrentWaveIndex]})
		return err
	})
	return d, err
}

// Create creates a draft release.
func (a *AgentReleases) Create(ctx context.Context, version string) (pgstore.AgentRelease, error) {
	var out pgstore.AgentRelease
	err := a.runner.RunTx(ctx, ScopePlatform, createSpec(version), func(ctx context.Context, q *pgstore.Queries, _ Recorder) error {
		if err := agentrelease.ValidateVersion(version); err != nil {
			return problem.InvalidRequest.WithDetail(err.Error())
		}
		var err error
		out, err = q.InsertAgentRelease(ctx, pgstore.InsertAgentReleaseParams{Version: version, CreatedBy: actorName(ctx)})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("a release with this version exists")
		}
		return err
	})
	return out, err
}

func createSpec(version string) ActionSpec {
	spec := SpecAgentReleaseCreate
	spec.Params = map[string]any{"version": version}
	t := releaseTarget(version)
	spec.Target = &t
	return spec
}

// UploadArtifact verifies the binary's minisign signature with the release public key, requires its trusted comment
// to name the release and arch (plan M4b.1 decision 12), and stores it as the artifact of arch. Published releases
// are immutable.
func (a *AgentReleases) UploadArtifact(ctx context.Context, version, arch string, binary []byte, minisigB64 string) (pgstore.AgentArtifact, error) {
	sum := sha256.Sum256(binary)
	art := pgstore.UpsertAgentArtifactParams{
		Version: version, Arch: arch, Sha256: hex.EncodeToString(sum[:]), Size: int64(len(binary)), Minisig: minisigB64,
		ObjectKey: agentrelease.ObjectKey(version, arch),
	}
	spec := uploadSpec(version, arch, binary, "binary", "", "")
	var out pgstore.AgentArtifact
	var lease uploadLease
	err := a.runner.RunExternal(ctx, ScopePlatform, spec,
		func(ctx context.Context, q *pgstore.Queries, _ Recorder) error {
			comment, err := a.checkUpload(ctx, q, a.verify, version, "", arch, binary, minisigB64)
			if err != nil {
				return err
			}
			if err := checkBinaryComment(comment, version, arch); err != nil {
				return err
			}
			lease, err = takeUploadLease(ctx, q, version, art.ObjectKey, a.storeTimeout)
			return err
		},
		func(ctx context.Context) error {
			return lease.store(ctx, func(ctx context.Context) error {
				return a.store.Put(ctx, art.ObjectKey, "application/octet-stream", "no-store", binary)
			})
		},
		func(ctx context.Context, q *pgstore.Queries, _ Recorder, externalErr error) error {
			if externalErr != nil {
				return lease.abandon(ctx, q, externalErr)
			}
			var err error
			out, err = q.UpsertAgentArtifact(ctx, art)
			if err != nil {
				return publishedRace(err, "artifacts of a published release cannot change")
			}
			return lease.drop(ctx, q)
		})
	if err != nil && problem.From(err) == problem.Internal {
		slog.ErrorContext(ctx, "storing an agent artifact failed", "version", version, "arch", arch, "error", err)
		return out, problem.UpstreamUnavailable.WithDetail("the artifact store is unavailable")
	}
	return out, err
}

// UploadPackage verifies the minisign signature of a Debian package with the release public key — paddock-revoke with
// the revocation release key (plan M4c decision 4) — and stores it below packages/, from where the Paddock autoinstall
// (plan M4b decision 1) or, for fleet-osquery, the agent (plan M5a decision 3) downloads it. packageVersion is the
// fleetd version of fleet-osquery and empty for every other package. It is audited as an artifact of kind deb.
// Published releases are immutable.
func (a *AgentReleases) UploadPackage(ctx context.Context, version, name, packageVersion, arch string, deb []byte, minisigB64 string) (pgstore.AgentPackage, error) {
	sum := sha256.Sum256(deb)
	pkg := pgstore.UpsertAgentPackageParams{
		Version: version, Name: name, Arch: arch, Sha256: hex.EncodeToString(sum[:]), Size: int64(len(deb)),
		Minisig: minisigB64, ObjectKey: agentrelease.PackageObjectKey(version, name, packageVersion, arch),
	}
	spec := uploadSpec(version, arch, deb, "deb", name, packageVersion)
	if packageVersion != "" {
		pkg.PackageVersion = &packageVersion
	}
	var out pgstore.AgentPackage
	var lease uploadLease
	err := a.runner.RunExternal(ctx, ScopePlatform, spec,
		func(ctx context.Context, q *pgstore.Queries, _ Recorder) error {
			if err := agentrelease.ValidatePackage(name, packageVersion); err != nil {
				return problem.InvalidRequest.WithDetail(err.Error())
			}
			comment, err := a.checkUpload(ctx, q, a.packageVerifier(name), version, name, arch, deb, minisigB64)
			if err != nil {
				return err
			}
			if err := checkPackageComment(name, comment, version, arch); err != nil {
				return err
			}
			if err := checkPackageControl(name, packageVersion, version, arch, deb); err != nil {
				return err
			}
			lease, err = takeUploadLease(ctx, q, version, pkg.ObjectKey, a.storeTimeout)
			return err
		},
		func(ctx context.Context) error {
			return lease.store(ctx, func(ctx context.Context) error {
				return a.store.Put(ctx, pkg.ObjectKey, "application/vnd.debian.binary-package", "no-store", deb)
			})
		},
		func(ctx context.Context, q *pgstore.Queries, _ Recorder, externalErr error) error {
			if externalErr != nil {
				return lease.abandon(ctx, q, externalErr)
			}
			var err error
			out, err = q.UpsertAgentPackage(ctx, pkg)
			if err != nil {
				return publishedRace(err, "artifacts of a published release cannot change")
			}
			return lease.drop(ctx, q)
		})
	if err != nil && problem.From(err) == problem.Internal {
		slog.ErrorContext(ctx, "storing an agent package failed", "version", version, "name", name, "arch", arch, "error", err)
		return out, problem.UpstreamUnavailable.WithDetail("the artifact store is unavailable")
	}
	return out, err
}

// uploadSpec is the audited action of uploading one release file: kind binary, or deb with the package name and, for
// fleet-osquery, its package version.
func uploadSpec(version, arch string, body []byte, kind, name, packageVersion string) ActionSpec {
	sum := sha256.Sum256(body)
	spec := SpecAgentReleaseUpload
	spec.Params = map[string]any{"version": version, "arch": arch, "sha256": hex.EncodeToString(sum[:]), "size": int64(len(body)),
		"kind": kind}
	if name != "" {
		spec.Params["name"] = name
	}
	if packageVersion != "" {
		spec.Params["package_version"] = packageVersion
	}
	t := releaseTarget(version)
	spec.Target = &t
	return spec
}

// packageVerifier is the verifier of a package; paddock-revoke's is the revocation release key's.
func (a *AgentReleases) packageVerifier(name string) VerifyRelease {
	if name == agentrelease.PackageRevoke {
		return a.verifyRevoke
	}
	return a.verify
}

// checkBinaryComment requires the trusted comment of an agent binary to name its release and arch (plan M4b.1
// decision 12).
func checkBinaryComment(comment, version, arch string) error {
	if v, signedArch, ok := releasesig.Parse(comment); !ok || v != version || signedArch != arch {
		return problem.ReleaseSignatureMismatch.WithDetail(fmt.Sprintf("the signed comment must be %q", releasesig.Comment(version, arch)))
	}
	return nil
}

// revokeCommentExempt kept paddock-revoke out of the trusted-comment check until the maintainer decided on the offline
// signing procedure of the revocation release key (ADR 0043 amendment 2026-11-11 c, PDK-1004). The maintainer ended the
// exemption from 0.1.0-alpha.10 on: paddock-revoke is signed offline with the release comment like every other package.
const revokeCommentExempt = false

// checkPackageComment requires the trusted comment of a Debian package to name the release it is stored under and the
// package's architecture, arch all for paddock-self-service (ADR 0043 amendment 2026-11-11 b), so that a package signed
// for another release cannot be stored under this one. fleet-osquery is bound to the release it is stored under, not
// to its fleetd version (amendment 2026-11-11 c). paddock-revoke is bound the same way, signed with the revocation
// release key.
func checkPackageComment(name, comment, version, arch string) error {
	if name == agentrelease.PackageRevoke && revokeCommentExempt {
		return nil
	}
	return checkBinaryComment(comment, version, arch)
}

// checkPackageControl requires the control file of a Debian package to name the package, version and architecture it
// is stored as (plan M19 D6, ADR 0043 amendment 2026-11-11 b): the trusted comment binds a package to its release and
// arch but not to its name, so without this check a validly signed paddock-supervisor could be stored as paddock-agent.
// The version is the release version in Debian form, for fleet-osquery its package_version, which the signature does
// not cover (amendment 2026-11-11 c).
func checkPackageControl(name, packageVersion, version, arch string, deb []byte) error {
	f, err := debcontrol.Read(bytes.NewReader(deb), int64(len(deb)))
	switch {
	case errors.Is(err, debcontrol.ErrUnsupportedCompression):
		return problem.UnsupportedControlCompression.WithDetail(err.Error())
	case err != nil:
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	wantVersion := agentrelease.DebianVersion(version)
	if name == agentrelease.PackageFleetd {
		wantVersion = packageVersion
	}
	switch {
	case f.Package != name:
		return problem.PackageNameMismatch.WithDetail(fmt.Sprintf("the control file names the package %.64q, not %q", f.Package, name))
	case f.Version != wantVersion:
		return problem.PackageVersionMismatch.WithDetail(fmt.Sprintf("the control file names the version %.64q, not %q", f.Version, wantVersion))
	case f.Architecture != arch:
		return problem.PackageArchMismatch.WithDetail(fmt.Sprintf("the control file names the architecture %.64q, not %q", f.Architecture, arch))
	}
	return nil
}

// errOnlyEd25519 tells the operator why a signature file is refused and how to get a supported key; minisign 0.4 of
// the Go tool creates SLH-DSA keys by default, whose signatures exceed the limit of ADR 0043 decision 5.
const errOnlyEd25519 = "only Ed25519 minisign keys are supported; create one with `minisign -G -E` (Go tool v0.4+) or the reference minisign `-G`"

// checkSignatureKind refuses a signature file that is oversized or made with another algorithm than Ed25519 with a
// message that names the supported key type. A malformed file passes here and fails verification.
func checkSignatureKind(sig []byte) error {
	if len(sig) > githubreleases.MaxMinisigBytes {
		return problem.InvalidRequest.WithDetail("the signature file exceeds 4 KiB; " + errOnlyEd25519)
	}
	lines := strings.SplitN(string(sig), "\n", 3)
	if len(lines) < 3 {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimRight(lines[1], "\r"))
	if err != nil || len(raw) < 2 {
		return nil
	}
	if alg := binary.LittleEndian.Uint16(raw[:2]); alg != minisign.EdDSA && alg != minisign.HashEdDSA {
		return problem.InvalidRequest.WithDetail("the signature uses another algorithm than Ed25519; " + errOnlyEd25519)
	}
	return nil
}

// checkFile validates a release file on its own — architecture, size and signature — and returns the signature's
// trusted comment. name is the package of a Debian package and empty for paddockd.
func checkFile(verify VerifyRelease, name, arch string, body []byte, minisigB64 string) (string, error) {
	archErr := agentrelease.ValidateArch(arch)
	if name != "" {
		archErr = agentrelease.ValidatePackageArch(name, arch)
	}
	if archErr != nil {
		return "", problem.InvalidRequest.WithDetail(archErr.Error())
	}
	if len(body) == 0 || len(body) > agentrelease.MaxArtifactBytes {
		return "", problem.InvalidRequest.WithDetail("the file must have 1 byte to 128 MiB")
	}
	sig, err := base64.StdEncoding.DecodeString(minisigB64)
	if err == nil {
		if sigErr := checkSignatureKind(sig); sigErr != nil {
			return "", sigErr
		}
	}
	var comment string
	ok := false
	if err == nil && verify != nil {
		comment, ok = verify(body, sig)
	}
	if !ok {
		return "", problem.InvalidRequest.WithDetail("X-Paddock-Minisig does not verify with the release public key of the file")
	}
	return comment, nil
}

// checkUpload validates an upload of a release file — the file itself (checkFile) and a draft release — and returns
// the signature's trusted comment.
func (a *AgentReleases) checkUpload(ctx context.Context, q *pgstore.Queries, verify VerifyRelease, version, name, arch string,
	body []byte, minisigB64 string) (string, error) {
	comment, err := checkFile(verify, name, arch, body, minisigB64)
	if err != nil {
		return "", err
	}
	r, err := q.GetAgentRelease(ctx, version)
	if err != nil {
		return "", notFound(err)
	}
	if r.Status != agentrelease.StatusDraft {
		return "", problem.InvalidState.WithDetail("artifacts of a published release cannot change")
	}
	return comment, nil
}

// uploadLease is an upload's lease on the object of its release file (PDK-496): publishing refuses while it is
// unexpired, and the object store write must end before it does.
type uploadLease struct {
	id       uuid.UUID
	deadline time.Time
}

// takeUploadLease leases the object of a release file for an upload whose write may take storeTimeout. The release
// must still be a draft — the guard of PDK-432 — and no other unexpired lease may hold the object; an expired one is
// taken over.
func takeUploadLease(ctx context.Context, q *pgstore.Queries, version, objectKey string, storeTimeout time.Duration) (uploadLease, error) {
	l := uploadLease{id: uuid.New(), deadline: time.Now().Add(storeTimeout)}
	_, err := q.TakeAgentUploadLease(ctx, pgstore.TakeAgentUploadLeaseParams{
		ID: l.id, ObjectKey: objectKey, LeaseSeconds: int32(agentrelease.UploadLeaseTTL / time.Second), Version: version,
	})
	if !db.IsNoRows(err) {
		return l, err
	}
	r, err := q.GetAgentRelease(ctx, version)
	if err != nil {
		return l, notFound(err)
	}
	if r.Status != agentrelease.StatusDraft {
		return l, problem.InvalidState.WithDetail("artifacts of a published release cannot change")
	}
	return l, problem.InvalidState.WithDetail("another upload of this file is in progress; try again when it has finished")
}

// store runs the object store write put within the lease's deadline. An interrupted write carries the context's
// error, because the store may still complete it.
func (l uploadLease) store(ctx context.Context, put func(ctx context.Context) error) error {
	ctx, cancel := context.WithDeadline(ctx, l.deadline)
	defer cancel()
	err := put(ctx)
	if err != nil && ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	return err
}

// abandon ends the lease of an upload whose write failed. Only a write the store rejected drops it; after any other
// failure — an interrupted write, a transport error, a server error — the store may still complete the write, so the
// lease stays until it expires and publishing does not start before then.
func (l uploadLease) abandon(ctx context.Context, q *pgstore.Queries, writeErr error) error {
	if !errors.Is(writeErr, objectstore.ErrRejected) {
		return nil
	}
	if _, err := q.DropAgentUploadLease(ctx, l.id); err != nil && !db.IsNoRows(err) {
		return err
	}
	return nil
}

// drop ends the lease of an upload that recorded its file, in the same transaction. A lease that expired — or was
// taken over after expiry — refuses the commit: publishing may have read the object meanwhile.
func (l uploadLease) drop(ctx context.Context, q *pgstore.Queries) error {
	valid, err := q.DropAgentUploadLease(ctx, l.id)
	if db.IsNoRows(err) || (err == nil && !valid) {
		return problem.InvalidState.WithDetail("the upload outlasted its lease; upload the file again")
	}
	return err
}

// Publish makes a draft release with at least one artifact available for rollouts. It refuses while an upload holds a
// lease on one of the release's files and verifies every stored object against its checksum (PDK-496).
func (a *AgentReleases) Publish(ctx context.Context, version string) (pgstore.AgentRelease, error) {
	spec := SpecAgentReleasePublish
	spec.Params = map[string]any{"version": version}
	t := releaseTarget(version)
	spec.Target = &t
	var out pgstore.AgentRelease
	err := a.runner.RunTx(ctx, ScopePlatform, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		r, err := q.LockAgentRelease(ctx, version)
		if err != nil {
			return notFound(err)
		}
		if r.Status != agentrelease.StatusDraft {
			return problem.InvalidState.WithDetail("the release is already published")
		}
		if err := q.DeleteExpiredAgentUploadLeases(ctx, version); err != nil {
			return err
		}
		leases, err := q.CountAgentUploadLeases(ctx, version)
		if err != nil {
			return err
		}
		if leases > 0 {
			return problem.InvalidState.WithDetail("an upload of this release is in progress; publish when it has finished")
		}
		arts, err := q.ListAgentArtifacts(ctx, version)
		if err != nil {
			return err
		}
		if len(arts) == 0 {
			return problem.InvalidState.WithDetail("upload at least one artifact before publishing")
		}
		arches := make([]string, len(arts))
		stored := make([]storedFile, 0, len(arts))
		for i, art := range arts {
			arches[i] = art.Arch
			stored = append(stored, storedFile{objectKey: art.ObjectKey, sha256: art.Sha256})
		}
		rec.SetParam("arches", arches)
		pkgs, err := q.ListAgentPackages(ctx, version)
		if err != nil {
			return err
		}
		for _, p := range pkgs {
			stored = append(stored, storedFile{objectKey: p.ObjectKey, sha256: p.Sha256})
		}
		if err := a.verifyStored(ctx, rec, version, stored); err != nil {
			return err
		}
		out, err = q.PublishAgentRelease(ctx, version)
		return publishedRace(err, "the release is already published")
	})
	return out, err
}

// storedFile is the object of a recorded release file with the checksum of its row.
type storedFile struct{ objectKey, sha256 string }

// verifyStored compares every stored object of a release with the checksum of its row. A mismatch — a write the store
// completed after its upload gave up on the lease — refuses the publish and names the objects in its audit event. It
// runs under the release's row lock, so it is bounded by verifyTimeout: a slow store must not hold the lock.
func (a *AgentReleases) verifyStored(ctx context.Context, rec Recorder, version string, files []storedFile) error {
	ctx, cancel := context.WithTimeout(ctx, a.verifyTimeout)
	defer cancel()
	var mismatched []string
	for _, f := range files {
		sum, found, err := a.store.SHA256(ctx, f.objectKey)
		if err != nil {
			slog.ErrorContext(ctx, "reading a stored release file failed", "version", version, "object", f.objectKey, "error", err)
			return problem.UpstreamUnavailable.WithDetail("the artifact store is unavailable")
		}
		if !found || sum != f.sha256 {
			mismatched = append(mismatched, f.objectKey)
		}
	}
	if len(mismatched) == 0 {
		return nil
	}
	rec.SetParam("mismatched_objects", mismatched)
	slog.WarnContext(ctx, "stored release files do not match their checksums", "version", version, "objects", mismatched)
	return problem.InvalidState.WithDetail("stored files do not match their checksums; upload them again before publishing")
}

// publishedRace maps the missing row of a draft-guarded write to invalid_state: the release was published after the
// draft check of the use case, by a concurrent upload, publish or import (PDK-432).
func publishedRace(err error, detail string) error {
	if db.IsNoRows(err) {
		return problem.InvalidState.WithDetail(detail)
	}
	return err
}

// HostArtifact is an agent binary of a release with its minisign signature file.
type HostArtifact struct {
	Arch            string
	Binary, Minisig []byte
}

// HostPackage is a Debian package of a release with its minisign signature file; PackageVersion is fleet-osquery's
// fleetd version and empty for every other package.
type HostPackage struct {
	Name, PackageVersion, Arch string
	Deb, Minisig               []byte
}

// PublishFromHost creates the release version (or continues its draft), uploads every artifact and package and
// publishes it, through the same use cases as the admin API and with the system actor of the host commands
// (`paddock-server admin agent-release`, plan M7b decision 31). Every file is verified before anything is created or
// stored, so a wrong signature leaves the release untouched; the refusal is audited as the failed upload of that file,
// as the API records it. An invalid version or a release without a binary is audited as a failed creation. A
// published release is refused.
func (a *AgentReleases) PublishFromHost(ctx context.Context, version string, artifacts []HostArtifact, packages []HostPackage) (ReleaseDetail, error) {
	ctx = systemPlatform(ctx)
	if err := agentrelease.ValidateVersion(version); err != nil {
		return ReleaseDetail{}, a.refuse(ctx, createSpec(version), problem.InvalidRequest.WithDetail(err.Error()))
	}
	if len(artifacts) == 0 {
		return ReleaseDetail{}, a.refuse(ctx, createSpec(version),
			problem.InvalidRequest.WithDetail("a release needs at least one agent binary"))
	}
	for _, art := range artifacts {
		comment, err := checkFile(a.verify, "", art.Arch, art.Binary, base64.StdEncoding.EncodeToString(art.Minisig))
		if err == nil {
			err = checkBinaryComment(comment, version, art.Arch)
		}
		if err != nil {
			return ReleaseDetail{}, a.refuse(ctx, uploadSpec(version, art.Arch, art.Binary, "binary", "", ""),
				fmt.Errorf("paddockd %s: %w", art.Arch, err))
		}
	}
	for _, pkg := range packages {
		err := agentrelease.ValidatePackage(pkg.Name, pkg.PackageVersion)
		if err != nil {
			err = problem.InvalidRequest.WithDetail(err.Error())
		} else {
			var comment string
			comment, err = checkFile(a.packageVerifier(pkg.Name), pkg.Name, pkg.Arch, pkg.Deb, base64.StdEncoding.EncodeToString(pkg.Minisig))
			if err == nil {
				err = checkPackageComment(pkg.Name, comment, version, pkg.Arch)
			}
			if err == nil {
				err = checkPackageControl(pkg.Name, pkg.PackageVersion, version, pkg.Arch, pkg.Deb)
			}
		}
		if err != nil {
			return ReleaseDetail{}, a.refuse(ctx, uploadSpec(version, pkg.Arch, pkg.Deb, "deb", pkg.Name, pkg.PackageVersion),
				fmt.Errorf("package %s %s: %w", pkg.Name, pkg.Arch, err))
		}
	}
	return a.publishVerified(ctx, version, artifacts, packages)
}

// publishVerified creates the release version (or continues its draft), uploads every artifact and package and
// publishes it, with the principal of ctx: the host command's system actor or the administrator of an import (ADR 0043
// decision 1). The caller has verified every file; a published release is refused.
func (a *AgentReleases) publishVerified(ctx context.Context, version string, artifacts []HostArtifact, packages []HostPackage) (ReleaseDetail, error) {
	if _, err := a.Create(ctx, version); err != nil {
		if !errors.Is(err, problem.AlreadyExists) {
			return ReleaseDetail{}, err
		}
		d, err := a.get(ctx, version)
		if err != nil {
			return ReleaseDetail{}, err
		}
		if d.Release.Status != agentrelease.StatusDraft {
			return ReleaseDetail{}, problem.InvalidState.WithDetail("release " + version + " is already published")
		}
	}
	for _, art := range artifacts {
		if _, err := a.UploadArtifact(ctx, version, art.Arch, art.Binary, base64.StdEncoding.EncodeToString(art.Minisig)); err != nil {
			return ReleaseDetail{}, fmt.Errorf("paddockd %s: %w", art.Arch, err)
		}
	}
	for _, pkg := range packages {
		if _, err := a.UploadPackage(ctx, version, pkg.Name, pkg.PackageVersion, pkg.Arch, pkg.Deb,
			base64.StdEncoding.EncodeToString(pkg.Minisig)); err != nil {
			return ReleaseDetail{}, fmt.Errorf("package %s %s: %w", pkg.Name, pkg.Arch, err)
		}
	}
	if _, err := a.Publish(ctx, version); err != nil {
		return ReleaseDetail{}, err
	}
	return a.get(ctx, version)
}

// refuse records one failed event of spec for a host command refused before any use case ran, and returns the refusal.
func (a *AgentReleases) refuse(ctx context.Context, spec ActionSpec, refusal error) error {
	if err := a.runner.RunTxRefusal(ctx, ScopePlatform, spec, refusal,
		func(context.Context, *pgstore.Queries, Recorder) error { return nil }); err != nil && !errors.Is(err, refusal) {
		return errors.Join(refusal, err)
	}
	return refusal
}

// RolloutOptions override the rollout defaults; nil keeps the default.
type RolloutOptions struct {
	Waves                   []int
	MinWaveMinutes          *int
	FailureThresholdPercent *int
	FailureThresholdMin     *int
}

// StartRollout starts the staged rollout of a published release. Only one rollout runs at a time.
func (a *AgentReleases) StartRollout(ctx context.Context, version string, o RolloutOptions) (pgstore.AgentRollout, error) {
	p := pgstore.InsertAgentRolloutParams{
		Version: version, MinWaveMinutes: agentrelease.DefaultMinWaveMinutes,
		FailureThresholdPercent: agentrelease.DefaultFailureThresholdPercent,
		FailureThresholdMin:     agentrelease.DefaultFailureThresholdMin, StartedBy: actorName(ctx),
	}
	waves := agentrelease.DefaultWaves
	if o.Waves != nil {
		waves = o.Waves
	}
	for _, w := range waves {
		p.Waves = append(p.Waves, int32(w)) //nolint:gosec // validated 1..100
	}
	setInt := func(dst *int32, src *int) {
		if src != nil {
			*dst = int32(min(max(*src, -1), 1<<30)) //nolint:gosec // clamped
		}
	}
	setInt(&p.MinWaveMinutes, o.MinWaveMinutes)
	setInt(&p.FailureThresholdPercent, o.FailureThresholdPercent)
	setInt(&p.FailureThresholdMin, o.FailureThresholdMin)
	spec := SpecAgentRolloutStart
	spec.Params = map[string]any{
		"version": version, "waves": waves, "min_wave_minutes": p.MinWaveMinutes,
		"failure_threshold_percent": p.FailureThresholdPercent, "failure_threshold_min": p.FailureThresholdMin,
	}
	t := releaseTarget(version)
	spec.Target = &t
	var out pgstore.AgentRollout
	err := a.runner.RunTx(ctx, ScopePlatform, spec, func(ctx context.Context, q *pgstore.Queries, _ Recorder) error {
		if err := a.validateRollout(waves, p); err != nil {
			return err
		}
		r, err := q.GetAgentRelease(ctx, version)
		if err != nil {
			return notFound(err)
		}
		if r.Status != agentrelease.StatusPublished {
			return problem.InvalidState.WithDetail("only published releases can be rolled out")
		}
		exists := problem.AlreadyExists.WithDetail("this release already has a rollout; resume it instead")
		if _, err := q.GetAgentRollout(ctx, version); err == nil {
			return exists
		}
		out, err = q.InsertAgentRollout(ctx, p)
		// A concurrent start of the same release passed the check above and committed first (PDK-452).
		if db.IsUniqueViolation(err, "agent_rollout_pkey") {
			return exists
		}
		if db.IsUniqueViolation(err, "agent_rollout_one_running_idx") {
			return problem.InvalidState.WithDetail("another rollout is running; halt it first")
		}
		return err
	})
	return out, err
}

func (a *AgentReleases) validateRollout(waves []int, p pgstore.InsertAgentRolloutParams) error {
	if err := agentrelease.ValidateWaves(waves); err != nil {
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	minWave := int32(agentrelease.MinWaveMinutesProduction)
	if a.development {
		minWave = 1
	}
	switch {
	case p.MinWaveMinutes < minWave:
		return problem.InvalidRequest.WithDetail(fmt.Sprintf("min_wave_minutes must be at least %d", minWave))
	case p.FailureThresholdPercent < 0 || p.FailureThresholdPercent > 100:
		return problem.InvalidRequest.WithDetail("failure_threshold_percent must be between 0 and 100")
	case p.FailureThresholdMin < 0:
		return problem.InvalidRequest.WithDetail("failure_threshold_min must not be negative")
	}
	return nil
}

// Halt stops a running rollout; devices are no longer offered the release.
func (a *AgentReleases) Halt(ctx context.Context, version string) (pgstore.AgentRollout, error) {
	reason := "halted by a platform administrator"
	return a.transition(ctx, SpecAgentRolloutHalt, version, agentrelease.RolloutRunning, agentrelease.RolloutHalted, &reason)
}

// StartRolloutFromHost is StartRollout with the system actor of the host commands (`paddock-server admin
// agent-rollout`, ADR 0034 amendment 2026-10-26): the same validation, problem codes and audit code as the API.
func (a *AgentReleases) StartRolloutFromHost(ctx context.Context, version string, o RolloutOptions) (pgstore.AgentRollout, error) {
	return a.StartRollout(systemPlatform(ctx), version, o)
}

// HaltFromHost is Halt with the system actor of the host commands (`paddock-server admin agent-rollout-halt`, ADR
// 0034 amendment 2026-10-26).
func (a *AgentReleases) HaltFromHost(ctx context.Context, version string) (pgstore.AgentRollout, error) {
	reason := "halted on the control-plane host"
	return a.transition(systemPlatform(ctx), SpecAgentRolloutHalt, version, agentrelease.RolloutRunning, agentrelease.RolloutHalted, &reason)
}

// Resume continues a halted rollout in the wave where it stopped; a rollout that had completed becomes the current
// release again. Failures reported before the resume no longer count (plan M2.1 decision 1).
func (a *AgentReleases) Resume(ctx context.Context, version string) (pgstore.AgentRollout, error) {
	return a.transition(ctx, SpecAgentRolloutResume, version, agentrelease.RolloutHalted, "", nil)
}

// ResumeFromHost is Resume with the system actor of the host commands (`paddock-server admin agent-rollout-resume`,
// ADR 0034 amendment 2026-10-26, PDK-452): it only continues a rollout that was started and halted.
func (a *AgentReleases) ResumeFromHost(ctx context.Context, version string) (pgstore.AgentRollout, error) {
	return a.Resume(systemPlatform(ctx), version)
}

// transition moves a rollout from status from to status to; an empty to resumes (running, or completed when the
// rollout had completed).
func (a *AgentReleases) transition(ctx context.Context, spec ActionSpec, version, from, to string, reason *string) (pgstore.AgentRollout, error) {
	spec.Params = map[string]any{"version": version}
	if reason != nil {
		spec.Params["reason"] = *reason
	}
	t := releaseTarget(version)
	spec.Target = &t
	var out pgstore.AgentRollout
	err := a.runner.RunTx(ctx, ScopePlatform, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		r, err := q.LockAgentRollout(ctx, version)
		if err != nil {
			return notFound(err)
		}
		if r.Status != from {
			return problem.InvalidState.WithDetail("the rollout is " + r.Status)
		}
		rec.SetParam("wave", r.CurrentWaveIndex)
		if to != "" {
			out, err = q.SetAgentRolloutStatus(ctx, pgstore.SetAgentRolloutStatusParams{Version: version, Status: to, HaltedReason: reason})
		} else {
			status := agentrelease.RolloutRunning
			if r.CompletedAt != nil {
				status = agentrelease.RolloutCompleted
			}
			out, err = q.ResumeAgentRollout(ctx, pgstore.ResumeAgentRolloutParams{Version: version, Status: status})
		}
		if db.IsUniqueViolation(err, "agent_rollout_one_running_idx") {
			return problem.InvalidState.WithDetail("another rollout is running; halt it first")
		}
		return err
	})
	return out, err
}

// EvaluateRollouts is the worker's rollout round (plan M2b decision 22, M2.1 decision 1): every running rollout
// halts when its failed devices reach the threshold, otherwise advances or completes; the current release (a
// completed rollout that devices are offered) halts when its failures within agentrelease.CurrentReleaseWindow reach
// the threshold. Each change is audited with the system as actor. It returns what devices are offered now (nil:
// nothing).
func (a *AgentReleases) EvaluateRollouts(ctx context.Context, now time.Time) (*agentrelease.Offer, error) {
	var evaluated []pgstore.AgentRollout
	if err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if evaluated, err = q.ListRunningAgentRollouts(ctx); err != nil {
			return err
		}
		current, err := q.CurrentAgentRollout(ctx)
		if err == nil && current.Status == agentrelease.RolloutCompleted {
			evaluated = append(evaluated, current)
		}
		if db.IsNoRows(err) {
			return nil
		}
		return err
	}); err != nil {
		return nil, err
	}
	for _, r := range evaluated {
		if err := a.evaluate(ctx, r, now); err != nil {
			return nil, fmt.Errorf("evaluate rollout %s: %w", r.Version, err)
		}
	}
	return a.offer(ctx)
}

// TargetSourceRelease is the source of the component targets derived from the current release.
const TargetSourceRelease = "agent_release"

// releaseComponents are the component targets the current release determines.
var releaseComponents = []string{components.Paddockd, components.Supervisor, components.Revoke, components.Fleetd}

// UpsertReleaseTargets writes the component targets of the current release (plan M8d decision 53): paddockd and the
// supervisor are the release version, paddock-revoke too when the release has its package, fleetd the newest
// published fleet-osquery package. Without a completed current rollout (none, running or halted) the four rows go.
func (a *AgentReleases) UpsertReleaseTargets(ctx context.Context) error {
	return a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		current, err := q.CurrentAgentRollout(ctx)
		if db.IsNoRows(err) || (err == nil && current.Status != agentrelease.RolloutCompleted) {
			return q.DeleteComponentTargets(ctx, releaseComponents)
		}
		if err != nil {
			return err
		}
		set := func(component, version string) error {
			return q.UpsertComponentTarget(ctx, pgstore.UpsertComponentTargetParams{Component: component, Version: version, Source: TargetSourceRelease})
		}
		drop := func(component string) error { return q.DeleteComponentTargets(ctx, []string{component}) }
		if err := set(components.Paddockd, current.Version); err != nil {
			return err
		}
		if err := set(components.Supervisor, current.Version); err != nil {
			return err
		}
		revoke, err := q.ReleaseHasPackage(ctx, pgstore.ReleaseHasPackageParams{Version: current.Version, Name: agentrelease.PackageRevoke})
		switch {
		case err != nil:
			return err
		case revoke:
			err = set(components.Revoke, current.Version)
		default:
			err = drop(components.Revoke)
		}
		if err != nil {
			return err
		}
		fleetd, err := q.NewestFleetdPackageVersion(ctx)
		switch {
		case db.IsNoRows(err):
			return drop(components.Fleetd)
		case err != nil:
			return err
		}
		return set(components.Fleetd, fleetd)
	})
}

// ComponentTargets lists the component targets for platform administrators (plan M8d decision 55).
func (a *AgentReleases) ComponentTargets(ctx context.Context) ([]pgstore.ComponentTarget, error) {
	if _, err := RequirePlatform(ctx); err != nil {
		return nil, err
	}
	var out []pgstore.ComponentTarget
	err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = q.ListPlatformComponentTargets(ctx)
		return err
	})
	return out, err
}

func (a *AgentReleases) evaluate(ctx context.Context, r pgstore.AgentRollout, now time.Time) error {
	stats, err := a.evaluationStats(ctx, r, now)
	if err != nil {
		return err
	}
	waves := make([]int, len(r.Waves))
	for i, w := range r.Waves {
		waves[i] = int(w)
	}
	in := agentrelease.Rollout{
		Waves: waves, CurrentWave: int(r.CurrentWaveIndex), WaveStartedAt: r.WaveStartedAt, MinWaveMinutes: int(r.MinWaveMinutes),
		FailurePercent: int(r.FailureThresholdPercent), FailureMin: int(r.FailureThresholdMin), Status: r.Status,
		Eligible: stats.Eligible, Failed: stats.Failed,
	}
	t := releaseTarget(r.Version)
	params := map[string]any{"version": r.Version, "eligible": stats.Eligible, "failed": stats.Failed}
	var spec ActionSpec
	var fn func(ctx context.Context, q *pgstore.Queries) error
	switch agentrelease.Decide(in, now) {
	case agentrelease.Halt:
		threshold := agentrelease.Threshold(stats.Eligible, in.FailurePercent, in.FailureMin)
		reason := fmt.Sprintf("%d failed devices reached the threshold of %d", stats.Failed, threshold)
		if r.Status == agentrelease.RolloutCompleted {
			reason = fmt.Sprintf("%d failed devices since %s reached the threshold of %d for the current release",
				stats.Failed, agentrelease.CurrentReleaseSince(r.EvaluationSince, now).UTC().Format(time.RFC3339), threshold)
		}
		params["reason"], params["wave"], params["threshold"] = reason, r.CurrentWaveIndex, threshold
		spec = ActionSpec{Code: audit.CodeAgentRolloutHalted}
		fn = func(ctx context.Context, q *pgstore.Queries) error {
			_, err := q.SetAgentRolloutStatus(ctx, pgstore.SetAgentRolloutStatusParams{Version: r.Version, Status: agentrelease.RolloutHalted, HaltedReason: &reason})
			return err
		}
	case agentrelease.Advance:
		params["wave"], params["percent"] = r.CurrentWaveIndex+1, r.Waves[r.CurrentWaveIndex+1]
		spec = ActionSpec{Code: audit.CodeAgentRolloutAdvanced}
		fn = func(ctx context.Context, q *pgstore.Queries) error {
			_, err := q.AdvanceAgentRollout(ctx, r.Version)
			return err
		}
	case agentrelease.Complete:
		spec = ActionSpec{Code: audit.CodeAgentRolloutCompleted}
		fn = func(ctx context.Context, q *pgstore.Queries) error {
			_, err := q.CompleteAgentRollout(ctx, r.Version)
			return err
		}
	default:
		return nil
	}
	spec.Target, spec.Params = &t, params
	slog.InfoContext(ctx, "agent rollout changed", "version", r.Version, "code", spec.Code, "eligible", stats.Eligible, "failed", stats.Failed)
	return a.runner.RunTx(ctx, ScopePlatform, spec, func(ctx context.Context, q *pgstore.Queries, _ Recorder) error { return fn(ctx, q) })
}

// evaluationStats counts the eligible and failed devices of a rollout: in the waves up to the current one with the
// failures since its start or last resume while it runs, and from agentrelease.CurrentReleaseSince once it is the
// current release.
func (a *AgentReleases) evaluationStats(ctx context.Context, r pgstore.AgentRollout, now time.Time) (pgstore.AgentRolloutStatsRow, error) {
	var stats pgstore.AgentRolloutStatsRow
	err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if r.Status == agentrelease.RolloutCompleted {
			c, err := q.CurrentReleaseStats(ctx, pgstore.CurrentReleaseStatsParams{Version: r.Version, Since: agentrelease.CurrentReleaseSince(r.EvaluationSince, now)})
			stats.Eligible, stats.Failed = c.Offered, c.Failed
			return err
		}
		e, err := q.RolloutEvaluationStats(ctx, pgstore.RolloutEvaluationStatsParams{
			Version: r.Version, Percent: r.Waves[r.CurrentWaveIndex], Since: r.EvaluationSince,
		})
		stats.Eligible, stats.Failed = e.Eligible, e.Failed
		return err
	})
	return stats, err
}

// offer reads the rollout devices are offered and its artifacts.
func (a *AgentReleases) offer(ctx context.Context) (*agentrelease.Offer, error) {
	var out *agentrelease.Offer
	err := a.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		r, err := q.CurrentAgentRollout(ctx)
		if db.IsNoRows(err) || (err == nil && r.Status == agentrelease.RolloutHalted) {
			return nil
		}
		if err != nil {
			return err
		}
		arts, err := q.ListAgentArtifacts(ctx, r.Version)
		if err != nil {
			return err
		}
		o := agentrelease.Offer{Version: r.Version, Status: r.Status, CurrentWave: int(r.CurrentWaveIndex), Artifacts: map[string]agentrelease.Artifact{}}
		for _, w := range r.Waves {
			o.Waves = append(o.Waves, int(w))
		}
		for _, art := range arts {
			o.Artifacts[art.Arch] = agentrelease.Artifact{SHA256: art.Sha256, Size: art.Size, Minisig: art.Minisig, ObjectKey: art.ObjectKey}
		}
		out = &o
		return nil
	})
	return out, err
}

// actorName is the recorded creator of releases and rollouts.
func actorName(ctx context.Context) string {
	p, _ := principal.From(ctx)
	if p.Display != "" {
		return p.Display
	}
	return p.ID.String()
}
