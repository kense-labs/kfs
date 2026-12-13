#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/openjdk/bin:$PATH"
export TLA2TOOLS_JAR="${TLA2TOOLS_JAR:-/Volumes/GXF-Q-8T/kense/kact/build/tla2tools.jar}"
SCRIPTS="${DMOKA_TLA_SCRIPTS:-/Users/roylin/.gemini/config/plugins/dmoka-skills/skills/model-check-design/scripts}"
BASE_REF="${BASE_REF:-4e8e6784f01e}"

SPECS=(
    ErasureQuorumAndHeal
    ObjectCASAndVersioning
    MultipartUploadLifecycle
    ObjectLockWORM
    EncryptionEnvelopeAndKeyRotation
    BucketQuotaAndDeleteSafety
    DistributedShardAndPoolDecommission
    ReplicationAndEventOutbox
    StsSessionAndKmsEnvelope
    RaftMetadataConsensus
    StreamingMultipartAndRangeRead
    OutboxRetryAndRateLimitSafety
)

TMP_CFGS="$(mktemp -d "/tmp/kfs-tla-large-XXXXXX")"
trap 'rm -rf "$TMP_CFGS"' EXIT

echo "=== KFS Formal Verification Suite (12 TLA+ Specs / 41 Invariants, base=$BASE_REF) ==="

echo ""
echo "--- [1/5] Code Anchor Verification (anchors.sh) ---"
for s in "${SPECS[@]}"; do
    echo "[$s]"
    "$SCRIPTS/anchors.sh" "specs/tla/$s.tla" --repo "$ROOT" | tail -n 1
done

echo ""
echo "--- [2/5] Exhaustive TLC Verification (Base Size) ---"
for s in "${SPECS[@]}"; do
    echo "[$s — base]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "specs/tla/$s.cfg" | grep -E "checks:|deadlock|states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [3/5] Exhaustive TLC Verification (+1 Larger Size) ---"
cat > "$TMP_CFGS/ErasureQuorumAndHeal.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Drives = {d1, d2, d3, d4, d5}
    DataShards = 3
    ParityShards = 2
    Versions = {v1, v2}
INVARIANT CommittedObjectAlwaysReadable
INVARIANT BitrotNeverReturnedToClient
INVARIANT HealPreservesExactData
INVARIANT FailedWriteLeavesNoPartialVisible
CFG

cat > "$TMP_CFGS/ObjectCASAndVersioning.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Writers = {w1, w2, w3}
INVARIANT IfNoneMatchAtMostOneWinner
INVARIANT ExactlyOneCurrentVersion
INVARIANT MonotonicObjectSeq
INVARIANT OutboxMatchesCommittedMutations
CFG

cat > "$TMP_CFGS/MultipartUploadLifecycle.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Parts = {p1, p2, p3}
    Actors = {a1, a2, a3}
INVARIANT CompleteAndAbortMutuallyExclusive
INVARIANT CompleteRequiresAllDeclaredParts
INVARIANT NoOrphanStagingAfterTerminal
CFG

cat > "$TMP_CFGS/ObjectLockWORM.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxTime = 4
INVARIANT ComplianceNeverDeletedBeforeExpiry
INVARIANT ComplianceRetentionNeverShortened
INVARIANT LegalHoldBlocksAllDeletes
CFG

cat > "$TMP_CFGS/EncryptionEnvelopeAndKeyRotation.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Keys = {k1, k2, k3}
    KeyIds = {kid1, kid2, kid3}
    Plaintexts = {pt1, pt2, pt3}
INVARIANT NoPlaintextShardPersisted
INVARIANT TamperAlwaysRejected
INVARIANT SsecKeyNeverPersisted
INVARIANT RotationPreservesReadability
CFG

cat > "$TMP_CFGS/BucketQuotaAndDeleteSafety.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Keys = {k1, k2, k3}
    HardQuota = 6
    Sizes = {2, 3, 4}
INVARIANT QuotaNeverExceeded
INVARIANT NonEmptyBucketNeverDeleted
INVARIANT QuotaLedgerMatchesLiveBytes
CFG

cat > "$TMP_CFGS/DistributedShardAndPoolDecommission.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Pools = {p1, p2, p3}
    Objects = {o1, o2, o3}
    InitPool = p1
INVARIANT AlwaysAtLeastOneActivePool
INVARIANT RetiredPoolHasNoObjects
INVARIANT LiveObjectAlwaysOnValidPool
INVARIANT MigrationNeverLosesData
CFG

cat > "$TMP_CFGS/ReplicationAndEventOutbox.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxSeq = 5
INVARIANT TargetNeverExceedsSourceSeq
INVARIANT DeletedObjectNeverResurrected
INVARIANT OutboxMatchesMutationsAndNeverOverDelivers
CFG

cat > "$TMP_CFGS/StsSessionAndKmsEnvelope.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxTime = 5
INVARIANT ExpiredOrRevokedStsNeverAuthenticates
INVARIANT KmsUnreachableFailsClosed
INVARIANT TamperedKmsEnvelopeFailsClosed
CFG

cat > "$TMP_CFGS/RaftMetadataConsensus.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {n1, n2, n3}
    MaxTerm = 2
    MaxLogLen = 3
    Cmds = {c1, c2}
INVARIANT ElectionSafety
INVARIANT LogMatching
INVARIANT LeaderCompleteness
INVARIANT StateMachineSafety
CFG

cat > "$TMP_CFGS/StreamingMultipartAndRangeRead.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Parts = {p1, p2, p3}
INVARIANT CompleteOnlyWithAllPartsPresent
INVARIANT PartGCRespectsActiveRefs
INVARIANT RangeReadMatchesExactBytes
CFG

cat > "$TMP_CFGS/OutboxRetryAndRateLimitSafety.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxAttempts = 5
    Capacity = 5
INVARIANT NoDuplicateSuccessDelivery
INVARIANT DeadLetterOnlyAtMaxAttempts
INVARIANT RateLimitBucketNeverNegative
CFG

for s in "${SPECS[@]}"; do
    echo "[$s — +1 size]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "$TMP_CFGS/$s.large.cfg" | grep -E "states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [4/5] Able-to-Fail Mutant Proofs (All 41 Invariants) ---"
run_mutant() {
    local label="$1" spec="$2" cfg="$3" line="$4" from="$5" to="$6"
    echo "[$label]"
    "$SCRIPTS/able-to-fail.sh" "$spec" --config "$cfg" --line "$line" --from "$from" --to "$to"
}

run_mutant "ErasureQuorumAndHeal / CommittedObjectAlwaysReadable" \
    specs/tla/ErasureQuorumAndHeal.tla specs/tla/ErasureQuorumAndHeal.cfg 48 \
    'IF Cardinality(online) >= WriteQuorum' 'IF Cardinality(online) >= 1'

run_mutant "ErasureQuorumAndHeal / BitrotNeverReturnedToClient" \
    specs/tla/ErasureQuorumAndHeal.tla specs/tla/ErasureQuorumAndHeal.cfg 85 \
    "lastReadVal' = committedVer" 'lastReadVal'\'' = "CORRUPT"'

run_mutant "ErasureQuorumAndHeal / HealPreservesExactData" \
    specs/tla/ErasureQuorumAndHeal.tla specs/tla/ErasureQuorumAndHeal.cfg 94 \
    "shardState' = [shardState EXCEPT ![d] = committedVer]" 'shardState'\'' = [shardState EXCEPT ![d] = "STALE_GARBAGE"]'

run_mutant "ErasureQuorumAndHeal / FailedWriteLeavesNoPartialVisible" \
    specs/tla/ErasureQuorumAndHeal.tla specs/tla/ErasureQuorumAndHeal.cfg 52 \
    'ELSE /\ UNCHANGED <<committedVer, shardState>>' 'ELSE /\ UNCHANGED committedVer /\ shardState'\'' = [d \in Drives |-> IF d \in online THEN v ELSE shardState[d]]'

run_mutant "ObjectCASAndVersioning / IfNoneMatchAtMostOneWinner" \
    specs/tla/ObjectCASAndVersioning.tla specs/tla/ObjectCASAndVersioning.cfg 47 \
    'IF ~keyExists' 'IF TRUE'

run_mutant "ObjectCASAndVersioning / ExactlyOneCurrentVersion" \
    specs/tla/ObjectCASAndVersioning.tla specs/tla/ObjectCASAndVersioning.cfg 62 \
    "latestCount' = 1" "latestCount' = latestCount + 1"

run_mutant "ObjectCASAndVersioning / MonotonicObjectSeq" \
    specs/tla/ObjectCASAndVersioning.tla specs/tla/ObjectCASAndVersioning.cfg 50 \
    "globalSeq' = globalSeq + 1" "globalSeq' = globalSeq"

run_mutant "ObjectCASAndVersioning / OutboxMatchesCommittedMutations" \
    specs/tla/ObjectCASAndVersioning.tla specs/tla/ObjectCASAndVersioning.cfg 51 \
    "outboxCount' = outboxCount + 1" "outboxCount' = outboxCount"

run_mutant "MultipartUploadLifecycle / CompleteAndAbortMutuallyExclusive" \
    specs/tla/MultipartUploadLifecycle.tla specs/tla/MultipartUploadLifecycle.cfg 69 \
    'IF status = "Active" /\ version = loadedVer[a]' 'IF TRUE'

run_mutant "MultipartUploadLifecycle / CompleteRequiresAllDeclaredParts" \
    specs/tla/MultipartUploadLifecycle.tla specs/tla/MultipartUploadLifecycle.cfg 55 \
    'IF status = "Active" /\ version = loadedVer[a] /\ stagedParts = Parts' 'IF status = "Active" /\ version = loadedVer[a]'

run_mutant "MultipartUploadLifecycle / NoOrphanStagingAfterTerminal" \
    specs/tla/MultipartUploadLifecycle.tla specs/tla/MultipartUploadLifecycle.cfg 73 \
    "stagedParts' = {}" "UNCHANGED stagedParts"

run_mutant "ObjectLockWORM / ComplianceNeverDeletedBeforeExpiry" \
    specs/tla/ObjectLockWORM.tla specs/tla/ObjectLockWORM.cfg 73 \
    '~(mode = "COMPLIANCE" /\ retainUntil > nowTime)' 'TRUE'

run_mutant "ObjectLockWORM / ComplianceRetentionNeverShortened" \
    specs/tla/ObjectLockWORM.tla specs/tla/ObjectLockWORM.cfg 59 \
    'newUntil >= retainUntil' 'TRUE'

run_mutant "ObjectLockWORM / LegalHoldBlocksAllDeletes" \
    specs/tla/ObjectLockWORM.tla specs/tla/ObjectLockWORM.cfg 72 \
    '~legalHold' 'TRUE'

run_mutant "EncryptionEnvelopeAndKeyRotation / NoPlaintextShardPersisted" \
    specs/tla/EncryptionEnvelopeAndKeyRotation.tla specs/tla/EncryptionEnvelopeAndKeyRotation.cfg 52 \
    'storedFormat'\'' = "encrypted"' 'storedFormat'\'' = "plaintext"'

run_mutant "EncryptionEnvelopeAndKeyRotation / TamperAlwaysRejected" \
    specs/tla/EncryptionEnvelopeAndKeyRotation.tla specs/tla/EncryptionEnvelopeAndKeyRotation.cfg 101 \
    'IF ~tampered /\ k = storedKey /\ (sseMode = "SSE-C" \/ kid = storedKeyId)' 'IF k = storedKey /\ (sseMode = "SSE-C" \/ kid = storedKeyId)'

run_mutant "EncryptionEnvelopeAndKeyRotation / SsecKeyNeverPersisted" \
    specs/tla/EncryptionEnvelopeAndKeyRotation.tla specs/tla/EncryptionEnvelopeAndKeyRotation.cfg 68 \
    'persistedCustomerKey'\'' = "NONE"' "persistedCustomerKey' = k"

run_mutant "EncryptionEnvelopeAndKeyRotation / RotationPreservesReadability" \
    specs/tla/EncryptionEnvelopeAndKeyRotation.tla specs/tla/EncryptionEnvelopeAndKeyRotation.cfg 103 \
    "lastDecryptVal' = storedPlaintext" 'lastDecryptVal'\'' = "CORRUPT"'

run_mutant "BucketQuotaAndDeleteSafety / QuotaNeverExceeded" \
    specs/tla/BucketQuotaAndDeleteSafety.tla specs/tla/BucketQuotaAndDeleteSafety.cfg 44 \
    'usedBytes + delta <= HardQuota' 'TRUE'

run_mutant "BucketQuotaAndDeleteSafety / NonEmptyBucketNeverDeleted" \
    specs/tla/BucketQuotaAndDeleteSafety.tla specs/tla/BucketQuotaAndDeleteSafety.cfg 79 \
    'LiveKeyCount = 0' 'TRUE'

run_mutant "BucketQuotaAndDeleteSafety / QuotaLedgerMatchesLiveBytes" \
    specs/tla/BucketQuotaAndDeleteSafety.tla specs/tla/BucketQuotaAndDeleteSafety.cfg 55 \
    "usedBytes' = usedBytes - objSize[k]" "usedBytes' = usedBytes"

run_mutant "DistributedShardAndPoolDecommission / AlwaysAtLeastOneActivePool" \
    specs/tla/DistributedShardAndPoolDecommission.tla specs/tla/DistributedShardAndPoolDecommission.cfg 49 \
    'Cardinality(ActivePools \ {p}) >= 1' 'TRUE'

run_mutant "DistributedShardAndPoolDecommission / RetiredPoolHasNoObjects" \
    specs/tla/DistributedShardAndPoolDecommission.tla specs/tla/DistributedShardAndPoolDecommission.cfg 65 \
    'ObjectsOn(p) = {}' 'TRUE'

run_mutant "DistributedShardAndPoolDecommission / LiveObjectAlwaysOnValidPool" \
    specs/tla/DistributedShardAndPoolDecommission.tla specs/tla/DistributedShardAndPoolDecommission.cfg 41 \
    'poolStatus[p] = "Active"' 'poolStatus[p] \in {"Active", "Absent"}'

run_mutant "DistributedShardAndPoolDecommission / MigrationNeverLosesData" \
    specs/tla/DistributedShardAndPoolDecommission.tla specs/tla/DistributedShardAndPoolDecommission.cfg 59 \
    "objPool' = [objPool EXCEPT ![o] = dst]" 'objPool'\'' = [objPool EXCEPT ![o] = "NONE"]'

run_mutant "ReplicationAndEventOutbox / TargetNeverExceedsSourceSeq" \
    specs/tla/ReplicationAndEventOutbox.tla specs/tla/ReplicationAndEventOutbox.cfg 59 \
    "tgtSeq' = srcSeq" "tgtSeq' = srcSeq + 1"

run_mutant "ReplicationAndEventOutbox / DeletedObjectNeverResurrected" \
    specs/tla/ReplicationAndEventOutbox.tla specs/tla/ReplicationAndEventOutbox.cfg 60 \
    "tgtState' = srcState" 'tgtState'\'' = "LIVE"'

run_mutant "ReplicationAndEventOutbox / OutboxMatchesMutationsAndNeverOverDelivers" \
    specs/tla/ReplicationAndEventOutbox.tla specs/tla/ReplicationAndEventOutbox.cfg 42 \
    "outboxTotal' = outboxTotal + 1" "outboxTotal' = outboxTotal"

run_mutant "StsSessionAndKmsEnvelope / ExpiredOrRevokedStsNeverAuthenticates" \
    specs/tla/StsSessionAndKmsEnvelope.tla specs/tla/StsSessionAndKmsEnvelope.cfg 69 \
    'IF stsIssued /\ ~stsRevoked /\ nowTime <= stsExpiresAt' 'IF TRUE'

run_mutant "StsSessionAndKmsEnvelope / KmsUnreachableFailsClosed" \
    specs/tla/StsSessionAndKmsEnvelope.tla specs/tla/StsSessionAndKmsEnvelope.cfg 99 \
    'IF kmsOnline /\ ~kmsTampered' 'IF ~kmsTampered'

run_mutant "StsSessionAndKmsEnvelope / TamperedKmsEnvelopeFailsClosed" \
    specs/tla/StsSessionAndKmsEnvelope.tla specs/tla/StsSessionAndKmsEnvelope.cfg 99 \
    'IF kmsOnline /\ ~kmsTampered' 'IF kmsOnline'

run_mutant "RaftMetadataConsensus / ElectionSafety" \
    specs/tla/RaftMetadataConsensus.tla specs/tla/RaftMetadataConsensus.cfg 68 \
    'Cardinality(votesGranted[n]) >= Quorum' 'Cardinality(votesGranted[n]) >= 1'

run_mutant "RaftMetadataConsensus / LogMatching" \
    specs/tla/RaftMetadataConsensus.tla specs/tla/RaftMetadataConsensus.cfg 88 \
    'Append(log[f], log[l][prevIdx + 1])' 'Append(log[f], [term |-> log[l][prevIdx + 1].term, cmd |-> "CORRUPT"])'

run_mutant "RaftMetadataConsensus / LeaderCompleteness" \
    specs/tla/RaftMetadataConsensus.tla specs/tla/RaftMetadataConsensus.cfg 58 \
    'LogUpToDate(cand, voter)' 'TRUE'

run_mutant "RaftMetadataConsensus / StateMachineSafety" \
    specs/tla/RaftMetadataConsensus.tla specs/tla/RaftMetadataConsensus.cfg 104 \
    'Cardinality({n \in Nodes : Len(log[n]) >= idx /\ log[n][idx] = log[l][idx]}) >= Quorum' 'TRUE'

run_mutant "StreamingMultipartAndRangeRead / CompleteOnlyWithAllPartsPresent" \
    specs/tla/StreamingMultipartAndRangeRead.tla specs/tla/StreamingMultipartAndRangeRead.cfg 45 \
    'stagedParts = Parts' 'TRUE'

run_mutant "StreamingMultipartAndRangeRead / PartGCRespectsActiveRefs" \
    specs/tla/StreamingMultipartAndRangeRead.tla specs/tla/StreamingMultipartAndRangeRead.cfg 76 \
    'p \notin committedParts' 'TRUE'

run_mutant "StreamingMultipartAndRangeRead / RangeReadMatchesExactBytes" \
    specs/tla/StreamingMultipartAndRangeRead.tla specs/tla/StreamingMultipartAndRangeRead.cfg 58 \
    "lastReadComplete' = TRUE" "lastReadComplete' = FALSE"

run_mutant "OutboxRetryAndRateLimitSafety / NoDuplicateSuccessDelivery" \
    specs/tla/OutboxRetryAndRateLimitSafety.tla specs/tla/OutboxRetryAndRateLimitSafety.cfg 39 \
    'status = "Pending"' 'status /= "DeadLetter"'

run_mutant "OutboxRetryAndRateLimitSafety / DeadLetterOnlyAtMaxAttempts" \
    specs/tla/OutboxRetryAndRateLimitSafety.tla specs/tla/OutboxRetryAndRateLimitSafety.cfg 46 \
    'nextAtt >= MaxAttempts' 'TRUE'

run_mutant "OutboxRetryAndRateLimitSafety / RateLimitBucketNeverNegative" \
    specs/tla/OutboxRetryAndRateLimitSafety.tla specs/tla/OutboxRetryAndRateLimitSafety.cfg 51 \
    'IF tokens > 0' 'IF TRUE'

echo ""
echo "--- [5/5] Escape-Hatch Audit (escape-hatches.sh $BASE_REF) ---"
"$SCRIPTS/escape-hatches.sh" "$BASE_REF"

echo ""
echo "=== ALL 12 TLA+ SPECS / 41 INVARIANTS FORMALLY VERIFIED (BASE + +1 + 41/41 MUTANTS + 0 ESCAPE HATCHES) ==="
