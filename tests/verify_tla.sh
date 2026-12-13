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
)

TMP_CFGS="$(mktemp -d "/tmp/kfs-tla-large-XXXXXX")"
trap 'rm -rf "$TMP_CFGS"' EXIT

echo "=== KFS Formal Verification Suite (6 TLA+ Specs / 21 Invariants, sync=$BASE_REF) ==="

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

for s in "${SPECS[@]}"; do
    echo "[$s — +1 size]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "$TMP_CFGS/$s.large.cfg" | grep -E "states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [4/5] Able-to-Fail Mutant Proofs (All 21 Invariants) ---"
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

echo ""
echo "--- [5/5] Escape-Hatch Audit (escape-hatches.sh $BASE_REF) ---"
"$SCRIPTS/escape-hatches.sh" "$BASE_REF"

echo ""
echo "=== ALL 6 TLA+ SPECS / 21 INVARIANTS FORMALLY VERIFIED (BASE + +1 + 21/21 MUTANTS + 0 ESCAPE HATCHES) ==="
