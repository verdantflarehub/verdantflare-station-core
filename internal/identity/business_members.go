package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

const (
	ProviderUnavailable Fault = "IDENTITY_PROVIDER_UNAVAILABLE"
	BusinessNotFound    Fault = "BUSINESS_IDENTITY_NOT_FOUND"
	Precondition        Fault = "PRECONDITION_FAILED"
	MappingExists       Fault = "IDENTITY_MAPPING_EXISTS"
	MappingInvalid      Fault = "IDENTITY_MAPPING_INVALID"
)

var providerRefPattern = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,63}$`)

// DirectoryQuery is sent only to a registered, authenticated provider client.
// Its local organization must be bound to the external organization by that
// provider's registration, not inferred from an email or a browser claim.
type DirectoryQuery struct {
	StationID               string
	LocalOrganizationID     string
	SubjectRef              string
	ExternalOrganizationRef string
	Revision                string
}

type DirectoryMember struct {
	DirectoryQuery
	Active bool
}

// BusinessDirectory must verify its registered service peer, response schema,
// current identity revision and local/external organization binding. It is a
// server-side dependency; no request is permitted to supply an implementation.
type BusinessDirectory interface {
	LookupMember(context.Context, DirectoryQuery) (DirectoryMember, error)
}

type BusinessService struct {
	identity  *Service
	providers map[string]BusinessDirectory
}

// NewBusinessService copies controlled provider registrations. No directory
// client is installed implicitly; unavailable providers always fail closed.
func NewBusinessService(identity *Service, providers map[string]BusinessDirectory) (*BusinessService, error) {
	if identity == nil || identity.Pool == nil || !validUUIDv7(identity.StationID) {
		return nil, Invalid
	}
	s := &BusinessService{identity: identity, providers: make(map[string]BusinessDirectory, len(providers))}
	for ref, client := range providers {
		if !providerRefPattern.MatchString(ref) || client == nil {
			return nil, Invalid
		}
		s.providers[ref] = client
	}
	return s, nil
}

type BusinessMemberRequest struct {
	ProviderRef             string `json:"provider_ref"`
	ExternalSubjectRef      string `json:"external_subject_ref"`
	ExternalOrganizationRef string `json:"external_organization_ref"`
	DirectoryRevision       string `json:"directory_revision"`
}

type BusinessMember struct {
	UserID         string `json:"user_id"`
	OrganizationID string `json:"organization_id"`
	Role           string `json:"role"`
}

type ExternalMappingRequest struct {
	BusinessMemberRequest
	LocalMemberRef string `json:"local_member_ref"`
}

type ExternalMapping struct {
	MappingID string `json:"mapping_id"`
	BusinessMember
	Revision     int64 `json:"revision"`
	MappingEpoch int64 `json:"mapping_epoch"`
	Active       bool  `json:"active"`
}

func passwordIdentity(kind string, hash *string) bool {
	return kind == "local_password" && hash != nil && *hash != ""
}

func opaqueIdentityRef(value string) bool {
	if len(value) == 0 || len(value) > 256 || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) || c == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func validBusinessRequest(r BusinessMemberRequest) bool {
	return providerRefPattern.MatchString(r.ProviderRef) && opaqueIdentityRef(r.ExternalSubjectRef) &&
		opaqueIdentityRef(r.ExternalOrganizationRef) && opaqueIdentityRef(r.DirectoryRevision)
}

func validOperationKey(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range []byte(value) {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

// lockManager repeats the current administrator session check inside the exact
// mutation transaction. Me followed by a separate unchecked transaction would
// permit a logout/disable race. Business and operator MCP credentials do not
// become administrator browser sessions here.
func (s *BusinessService) lockManager(ctx context.Context, tx pgx.Tx, token string) (BusinessMember, error) {
	var actor BusinessMember
	if !validBearerToken(token) {
		return actor, Unauthenticated
	}
	sum := sha256.Sum256([]byte(token))
	// User row before session row (station-wide order, see locks.go): a
	// concurrent password change holds the user and then revokes sessions.
	owner, err := tokenOwner(ctx, tx, sum[:])
	if errors.Is(err, Unauthenticated) {
		return actor, Denied
	}
	if err != nil {
		return actor, err
	}
	if err = lockUsers(ctx, tx, map[string]bool{owner: false}); err != nil {
		return actor, err
	}
	err = tx.QueryRow(ctx, `SELECT u.user_id::text,o.organization_id::text,m.role
 FROM station.sessions se JOIN station.users u USING(user_id)
 JOIN station.organizations o USING(organization_id)
 JOIN station.memberships m ON m.user_id=se.user_id AND m.organization_id=se.organization_id
 WHERE se.token_hash=$1 AND se.credential_kind='session' AND se.revoked_at IS NULL
 AND se.expires_at>now() AND se.revocation_version=u.revocation_version
 AND u.identity_kind='local_password' AND u.status='active'
 AND (u.locked_until IS NULL OR u.locked_until<=now())
 AND o.status='active' AND m.active AND m.role='admin'
 FOR SHARE OF se,u,o,m`, sum[:]).Scan(&actor.UserID, &actor.OrganizationID, &actor.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return actor, Denied
	}
	return actor, err
}

func (s *BusinessService) checkDirectory(ctx context.Context, org string, r BusinessMemberRequest) error {
	client := s.providers[r.ProviderRef]
	if client == nil {
		return ProviderUnavailable
	}
	query := DirectoryQuery{s.identity.StationID, org, r.ExternalSubjectRef, r.ExternalOrganizationRef, r.DirectoryRevision}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	member, err := client.LookupMember(bounded, query)
	if err != nil || bounded.Err() != nil {
		return ProviderUnavailable
	}
	if !member.Active || member.DirectoryQuery != query {
		return Denied
	}
	return nil
}

// identityOperation serializes a logical idempotency namespace, compares the
// original typed payload and writes the result in the mutation's transaction.
func identityOperation(ctx context.Context, tx pgx.Tx, actor BusinessMember, action, key string, input, output any, effect func() error) error {
	if !validOperationKey(key) {
		return Invalid
	}
	data, err := json.Marshal(input)
	if err != nil {
		return Invalid
	}
	sum := sha256.Sum256(data)
	namespace := actor.OrganizationID + ":" + actor.UserID + ":" + action + ":" + key
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", namespace); err != nil {
		return err
	}
	var previous, result []byte
	err = tx.QueryRow(ctx, `SELECT request_hash,result FROM station.business_identity_operations
 WHERE organization_id=$1 AND actor_user_id=$2 AND action=$3 AND idempotency_key=$4`, actor.OrganizationID, actor.UserID, action, key).Scan(&previous, &result)
	if err == nil {
		if !bytesEqualHash(previous, sum) {
			return Conflict
		}
		return json.Unmarshal(result, output)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err = effect(); err != nil {
		return err
	}
	result, err = json.Marshal(output)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.business_identity_operations
 (organization_id,actor_user_id,action,idempotency_key,request_hash,result) VALUES($1,$2,$3,$4,$5,$6)`,
		actor.OrganizationID, actor.UserID, action, key, sum[:], result)
	return err
}

func bytesEqualHash(previous []byte, current [32]byte) bool {
	if len(previous) != len(current) {
		return false
	}
	// This is an idempotency payload digest, not an authentication secret.
	return string(previous) == string(current[:])
}

func auditBusinessIdentity(ctx context.Context, tx pgx.Tx, requestID string, actor BusinessMember, action, kind, target, reason string, before, after *int64) error {
	id, err := newID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.audit_events(event_id,request_id,user_id,organization_id,
 action,outcome,identity_target_kind,identity_target_id,identity_reason_code,before_identity_revision,after_identity_revision)
 VALUES($1,$2,$3,$4,$5,'succeeded',$6,$7,$8,$9,$10)`, id, requestID, actor.UserID, actor.OrganizationID,
		action, kind, target, reason, before, after)
	return err
}

func (s *BusinessService) ProvisionMember(ctx context.Context, requestID, adminToken, key string, r BusinessMemberRequest) (BusinessMember, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out BusinessMember
	if !validBusinessRequest(r) || !validOperationKey(key) {
		return out, Invalid
	}
	tx, err := s.identity.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.lockManager(ctx, tx, adminToken)
	if err != nil {
		return out, err
	}
	if err = s.checkDirectory(ctx, actor.OrganizationID, r); err != nil {
		return out, err
	}
	err = identityOperation(ctx, tx, actor, "provision_member", key, r, &out, func() error {
		// Different administrators and idempotency keys must still converge on
		// the same immutable provider subject and its membership row.
		if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,1))", r.ProviderRef+":"+r.ExternalSubjectRef); e != nil {
			return e
		}
		var user, status string
		e := tx.QueryRow(ctx, `SELECT user_id::text,status FROM station.users WHERE identity_kind='federated'
 AND provider_ref=$1 AND provider_subject_ref=$2 FOR UPDATE`, r.ProviderRef, r.ExternalSubjectRef).Scan(&user, &status)
		if e == nil && status != "active" {
			return Denied
		}
		if errors.Is(e, pgx.ErrNoRows) {
			user, e = newID()
			if e != nil {
				return e
			}
			_, e = tx.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash,identity_kind,provider_ref,provider_subject_ref)
 VALUES($1,$2,NULL,'federated',$3,$4)`, user, "fed_"+user, r.ProviderRef, r.ExternalSubjectRef)
		}
		if e != nil {
			return e
		}
		var role string
		var active bool
		e = tx.QueryRow(ctx, `SELECT role,active FROM station.memberships WHERE user_id=$1 AND organization_id=$2 FOR UPDATE`, user, actor.OrganizationID).Scan(&role, &active)
		if e == nil && (role != "member" || !active) {
			return Conflict // Provisioning never reactivates a disabled member.
		}
		if errors.Is(e, pgx.ErrNoRows) {
			_, e = tx.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, user, actor.OrganizationID)
		}
		if e != nil {
			return e
		}
		out = BusinessMember{user, actor.OrganizationID, "member"}
		return auditBusinessIdentity(ctx, tx, requestID, actor, "identity.member.provision", "business_member", user, "administrator", nil, nil)
	})
	if err != nil {
		return BusinessMember{}, err
	}
	// A replay may return the original result, but must never call a disabled
	// membership active or resurrect it as a side effect of provisioning.
	var active bool
	err = tx.QueryRow(ctx, `SELECT m.active AND m.role='member' AND u.status='active'
 FROM station.memberships m JOIN station.users u USING(user_id)
 WHERE m.user_id=$1 AND m.organization_id=$2 FOR SHARE OF m,u`, out.UserID, actor.OrganizationID).Scan(&active)
	if err != nil || !active {
		if err == nil || errors.Is(err, pgx.ErrNoRows) {
			err = Denied
		}
		return BusinessMember{}, err
	}
	return out, tx.Commit(ctx)
}

func (s *BusinessService) CreateMapping(ctx context.Context, requestID, adminToken, key string, r ExternalMappingRequest) (ExternalMapping, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out ExternalMapping
	if !validBusinessRequest(r.BusinessMemberRequest) || !validUUIDv7(r.LocalMemberRef) || !validOperationKey(key) {
		return out, Invalid
	}
	tx, err := s.identity.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.lockManager(ctx, tx, adminToken)
	if err != nil {
		return out, err
	}
	if err = s.checkDirectory(ctx, actor.OrganizationID, r.BusinessMemberRequest); err != nil {
		return out, err
	}
	err = identityOperation(ctx, tx, actor, "create_mapping", key, r, &out, func() error {
		var valid bool
		e := tx.QueryRow(ctx, `SELECT u.identity_kind='federated' AND u.provider_ref=$3
 AND u.provider_subject_ref=$4 AND u.status='active' AND m.role='member' AND m.active
 FROM station.users u JOIN station.memberships m USING(user_id)
 WHERE u.user_id=$1 AND m.organization_id=$2 FOR SHARE OF u,m`, r.LocalMemberRef, actor.OrganizationID, r.ProviderRef, r.ExternalSubjectRef).Scan(&valid)
		if errors.Is(e, pgx.ErrNoRows) {
			return BusinessNotFound
		}
		if e == nil && !valid {
			return MappingInvalid
		}
		if e != nil {
			return e
		}
		id, e := newID()
		if e != nil {
			return e
		}
		out = ExternalMapping{id, BusinessMember{r.LocalMemberRef, actor.OrganizationID, "member"}, 1, 1, true}
		_, e = tx.Exec(ctx, `INSERT INTO station.external_identity_mappings(mapping_id,station_id,provider_ref,
 external_subject_ref,external_organization_ref,directory_revision,local_user_id,local_organization_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, id, s.identity.StationID, r.ProviderRef,
			r.ExternalSubjectRef, r.ExternalOrganizationRef, r.DirectoryRevision, r.LocalMemberRef, actor.OrganizationID)
		if e != nil {
			return e
		}
		var actual string
		e = tx.QueryRow(ctx, "SELECT mapping_id::text FROM station.external_identity_mappings WHERE mapping_id=$1", id).Scan(&actual)
		if errors.Is(e, pgx.ErrNoRows) {
			return MappingExists
		}
		if e != nil {
			return e
		}
		before, after := int64(0), int64(1)
		return auditBusinessIdentity(ctx, tx, requestID, actor, "identity.mapping.create", "external_mapping", id, "administrator", &before, &after)
	})
	if err != nil {
		return ExternalMapping{}, err
	}
	var current bool
	err = tx.QueryRow(ctx, `SELECT active AND revision=$2 AND mapping_epoch=$3
 FROM station.external_identity_mappings WHERE mapping_id=$1 FOR SHARE`, out.MappingID, out.Revision, out.MappingEpoch).Scan(&current)
	if err != nil || !current {
		if err == nil || errors.Is(err, pgx.ErrNoRows) {
			err = Conflict
		}
		return ExternalMapping{}, err
	}
	return out, tx.Commit(ctx)
}

type RevokeMappingRequest struct {
	MappingID        string `json:"mapping_id"`
	ExpectedRevision int64  `json:"expected_revision"`
	Reason           string `json:"reason"`
}

func validRevocationReason(reason string) bool {
	return reason == "user_request" || reason == "membership_changed" || reason == "security"
}

func (s *BusinessService) queueInvalidation(ctx context.Context, tx pgx.Tx, mapping string, epoch int64) error {
	event, err := newID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.identity_mapping_invalidations(event_id,station_id,mapping_id,mapping_epoch)
 VALUES($1,$2,$3,$4)`, event, s.identity.StationID, mapping, epoch)
	return err
}

func (s *BusinessService) RevokeMapping(ctx context.Context, requestID, adminToken, key string, r RevokeMappingRequest) (ExternalMapping, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out ExternalMapping
	if !validUUIDv7(r.MappingID) || r.ExpectedRevision < 1 || !validRevocationReason(r.Reason) || !validOperationKey(key) {
		return out, Invalid
	}
	tx, err := s.identity.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.lockManager(ctx, tx, adminToken)
	if err != nil {
		return out, err
	}
	err = identityOperation(ctx, tx, actor, "revoke_mapping", key, r, &out, func() error {
		out.MappingID = r.MappingID
		out.OrganizationID, out.Role = actor.OrganizationID, "member"
		e := tx.QueryRow(ctx, `SELECT local_user_id::text,revision,mapping_epoch,active
 FROM station.external_identity_mappings WHERE mapping_id=$1 AND local_organization_id=$2
 AND station_id=$3 FOR UPDATE`, r.MappingID, actor.OrganizationID, s.identity.StationID).Scan(&out.UserID, &out.Revision, &out.MappingEpoch, &out.Active)
		if errors.Is(e, pgx.ErrNoRows) {
			return BusinessNotFound
		}
		if e != nil {
			return e
		}
		if out.Revision != r.ExpectedRevision {
			return Precondition
		}
		if !out.Active {
			return Conflict
		}
		out.Active = false
		out.Revision++
		out.MappingEpoch++
		if _, e = tx.Exec(ctx, `UPDATE station.external_identity_mappings
 SET active=false,revoked_at=now(),revision=$2,mapping_epoch=$3 WHERE mapping_id=$1`, out.MappingID, out.Revision, out.MappingEpoch); e != nil {
			return e
		}
		if e = s.queueInvalidation(ctx, tx, out.MappingID, out.MappingEpoch); e != nil {
			return e
		}
		before := out.Revision - 1
		return auditBusinessIdentity(ctx, tx, requestID, actor, "identity.mapping.revoke", "external_mapping", out.MappingID, r.Reason, &before, &out.Revision)
	})
	if err != nil {
		return ExternalMapping{}, err
	}
	return out, tx.Commit(ctx)
}

type DisableBusinessMemberRequest struct {
	UserID string `json:"user_id"`
	Reason string `json:"reason"`
}

type DisabledBusinessMember struct {
	BusinessMember
	Active bool `json:"active"`
}

func (s *BusinessService) DisableMember(ctx context.Context, requestID, adminToken, key string, r DisableBusinessMemberRequest) (DisabledBusinessMember, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out DisabledBusinessMember
	if !validUUIDv7(r.UserID) || !validRevocationReason(r.Reason) || !validOperationKey(key) {
		return out, Invalid
	}
	tx, err := s.identity.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.lockManager(ctx, tx, adminToken)
	if err != nil {
		return out, err
	}
	err = identityOperation(ctx, tx, actor, "disable_member", key, r, &out, func() error {
		var role string
		e := tx.QueryRow(ctx, `SELECT m.role FROM station.memberships m JOIN station.users u USING(user_id)
 WHERE m.user_id=$1 AND m.organization_id=$2 AND u.identity_kind='federated'
 FOR UPDATE OF m`, r.UserID, actor.OrganizationID).Scan(&role)
		if errors.Is(e, pgx.ErrNoRows) {
			return BusinessNotFound
		}
		if e != nil {
			return e
		}
		if role != "member" {
			return Denied
		}
		if _, e = tx.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2`, r.UserID, actor.OrganizationID); e != nil {
			return e
		}
		rows, e := tx.Query(ctx, `UPDATE station.external_identity_mappings
 SET active=false,revoked_at=now(),revision=revision+1,mapping_epoch=mapping_epoch+1
 WHERE local_user_id=$1 AND local_organization_id=$2 AND active
 RETURNING mapping_id::text,mapping_epoch,revision`, r.UserID, actor.OrganizationID)
		if e != nil {
			return e
		}
		type invalidation struct {
			id       string
			epoch    int64
			revision int64
		}
		var events []invalidation
		for rows.Next() {
			var event invalidation
			if e = rows.Scan(&event.id, &event.epoch, &event.revision); e != nil {
				rows.Close()
				return e
			}
			events = append(events, event)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for _, event := range events {
			if e = s.queueInvalidation(ctx, tx, event.id, event.epoch); e != nil {
				return e
			}
			before := event.revision - 1
			if e = auditBusinessIdentity(ctx, tx, requestID, actor, "identity.mapping.revoke", "external_mapping", event.id, r.Reason, &before, &event.revision); e != nil {
				return e
			}
		}
		out = DisabledBusinessMember{BusinessMember{r.UserID, actor.OrganizationID, "member"}, false}
		return auditBusinessIdentity(ctx, tx, requestID, actor, "identity.member.disable", "business_member", r.UserID, r.Reason, nil, nil)
	})
	if err != nil {
		return DisabledBusinessMember{}, err
	}
	return out, tx.Commit(ctx)
}
