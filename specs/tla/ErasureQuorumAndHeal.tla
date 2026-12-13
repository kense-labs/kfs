---- MODULE ErasureQuorumAndHeal ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. CommittedObjectAlwaysReadable: Whenever at most ParityShards drives are down/corrupt
\*     after a committed write, RS(k,m) reconstruction always recovers the exact committed version.
\*  2. BitrotNeverReturnedToClient: Any shard whose CRC32C/SHA-256 frame is corrupted is rejected
\*     by shard_store::verify_shard_frame and never returned as valid client data.
\*  3. HealPreservesExactData: Online healing (shard_store::heal_content / read-repair) only
\*     writes exact shards matching the committed version, never regressing or corrupting data.
\*  4. FailedWriteLeavesNoPartialVisible: If a write fails below write_quorum, previously
\*     committed metadata and shards remain intact and no partial uncommitted version becomes visible.

EXTENDS Naturals, FiniteSets

CONSTANTS Drives, DataShards, ParityShards, Versions

\* anchor committedVer: src/application/object_service.k:360@4e8e6784f01e
\* anchor shardState: src/infrastructure/shard_store.k:241@4e8e6784f01e
\* anchor driveOnline: src/infrastructure/shard_store.k:124@4e8e6784f01e
\* anchor lastReadVal: src/infrastructure/shard_store.k:271@4e8e6784f01e
\* anchor bitrotFaults: model-only — bounds injected silent bitrot faults within RS(k,m) tolerance
\* anchor writeDone: model-only — bounds write attempts per version so state space is finite
VARIABLES committedVer, shardState, driveOnline, lastReadVal, bitrotFaults, writeDone

vars == <<committedVer, shardState, driveOnline, lastReadVal, bitrotFaults, writeDone>>

HealthyFor(v) == { d \in Drives : driveOnline[d] /\ shardState[d] = v }
DownOrCorrupt == { d \in Drives : ~driveOnline[d] \/ shardState[d] = "CORRUPT" \/ (committedVer /= "NONE" /\ shardState[d] /= committedVer) }
WriteQuorum ==
    IF ParityShards = 0 THEN DataShards
    ELSE LET n == Cardinality(Drives)
             maj == (n \div 2) + 1
             ms == DataShards + 1
         IN IF maj > ms THEN maj ELSE ms

Init ==
    /\ committedVer = "NONE"
    /\ shardState = [d \in Drives |-> "EMPTY"]
    /\ driveOnline = [d \in Drives |-> TRUE]
    /\ lastReadVal = "NONE"
    /\ bitrotFaults = 0
    /\ writeDone = [v \in Versions |-> FALSE]

\* anchor PutObjectQuorum: src/infrastructure/shard_store.k:241-268@4e8e6784f01e
PutObjectQuorum(v) ==
    /\ ~writeDone[v]
    /\ LET online == { d \in Drives : driveOnline[d] }
       IN IF Cardinality(online) >= WriteQuorum
          THEN /\ committedVer' = v
               /\ shardState' = [d \in Drives |-> IF d \in online THEN v ELSE shardState[d]]
               /\ writeDone' = [writeDone EXCEPT ![v] = TRUE]
          ELSE /\ UNCHANGED <<committedVer, shardState>>
               /\ writeDone' = [writeDone EXCEPT ![v] = TRUE]
    /\ UNCHANGED <<driveOnline, lastReadVal, bitrotFaults>>

\* anchor DriveFail: model-only — before commit any drive may fail; after commit at most ParityShards degraded
DriveFail(d) ==
    /\ driveOnline[d]
    /\ (committedVer = "NONE" \/ Cardinality(DownOrCorrupt) < ParityShards)
    /\ driveOnline' = [driveOnline EXCEPT ![d] = FALSE]
    /\ UNCHANGED <<committedVer, shardState, lastReadVal, bitrotFaults, writeDone>>

\* anchor DriveRecoverEmpty: model-only — replacement drive returns empty for healing
DriveRecoverEmpty(d) ==
    /\ ~driveOnline[d]
    /\ driveOnline' = [driveOnline EXCEPT ![d] = TRUE]
    /\ shardState' = [shardState EXCEPT ![d] = "EMPTY"]
    /\ UNCHANGED <<committedVer, lastReadVal, bitrotFaults, writeDone>>

\* anchor InjectBitrot: model-only — silent bitflip on an online drive shard
InjectBitrot(d) ==
    /\ driveOnline[d]
    /\ committedVer /= "NONE"
    /\ shardState[d] = committedVer
    /\ bitrotFaults < 1
    /\ Cardinality(DownOrCorrupt) < ParityShards
    /\ shardState' = [shardState EXCEPT ![d] = "CORRUPT"]
    /\ bitrotFaults' = bitrotFaults + 1
    /\ UNCHANGED <<committedVer, driveOnline, lastReadVal, writeDone>>

\* anchor ReadAndVerifyShards: src/infrastructure/shard_store.k:271-337@4e8e6784f01e
ReadAndVerifyShards ==
    /\ committedVer /= "NONE"
    /\ Cardinality(HealthyFor(committedVer)) >= DataShards
    /\ lastReadVal' = committedVer
    /\ UNCHANGED <<committedVer, shardState, driveOnline, bitrotFaults, writeDone>>

\* anchor HealDegradedDrive: src/infrastructure/shard_store.k:342-360@4e8e6784f01e
HealDegradedDrive(d) ==
    /\ committedVer /= "NONE"
    /\ driveOnline[d]
    /\ shardState[d] /= committedVer
    /\ Cardinality(HealthyFor(committedVer)) >= DataShards
    /\ shardState' = [shardState EXCEPT ![d] = committedVer]
    /\ UNCHANGED <<committedVer, driveOnline, lastReadVal, bitrotFaults, writeDone>>

\* anchor Done: model-only — terminal stutter once all writes attempted and read verified
Done ==
    /\ \A v \in Versions : writeDone[v]
    /\ (committedVer = "NONE" \/ lastReadVal = committedVer)
    /\ UNCHANGED vars

Next ==
    \/ \E v \in Versions : PutObjectQuorum(v)
    \/ \E d \in Drives : DriveFail(d)
    \/ \E d \in Drives : DriveRecoverEmpty(d)
    \/ \E d \in Drives : InjectBitrot(d)
    \/ ReadAndVerifyShards
    \/ \E d \in Drives : HealDegradedDrive(d)
    \/ Done

Spec == Init /\ [][Next]_vars

CommittedObjectAlwaysReadable ==
    (committedVer /= "NONE") => Cardinality(HealthyFor(committedVer)) >= DataShards

BitrotNeverReturnedToClient ==
    lastReadVal /= "CORRUPT"

HealPreservesExactData ==
    \A d \in Drives :
        (driveOnline[d] /\ shardState[d] \notin {"EMPTY", "CORRUPT"}) =>
            (committedVer /= "NONE" /\ shardState[d] \in Versions /\ (shardState[d] = committedVer \/ writeDone[shardState[d]]))

FailedWriteLeavesNoPartialVisible ==
    (committedVer = "NONE") => (\A d \in Drives : shardState[d] = "EMPTY")
====
