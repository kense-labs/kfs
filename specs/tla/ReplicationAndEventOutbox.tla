---- MODULE ReplicationAndEventOutbox ----
\* sync: bb1637b70de7
\* Promises:
\*  1. TargetNeverExceedsSourceSeq: Monotonic replication ledger never advances target sequence
\*     beyond source commit sequence (enterprise_service::cmd_sync_replication).
\*  2. DeletedObjectNeverResurrected: Once a source delete marker is replicated at the latest seq,
\*     the target reflects DELETED and never resurrects stale data.
\*  3. OutboxMatchesMutationsAndNeverOverDelivers: Every source Put/Delete records an event outbox
\*     entry and deliveries never exceed recorded outbox events (enterprise_service::cmd_emit_object_event).

EXTENDS Naturals

CONSTANTS MaxSeq

\* anchor srcSeq: src/application/object_service.k:365@bb1637b70de7
\* anchor srcState: src/application/object_service.k:575@bb1637b70de7
\* anchor tgtSeq: src/application/enterprise_service.k:590@bb1637b70de7
\* anchor tgtState: src/application/enterprise_service.k:565@bb1637b70de7
\* anchor repSeq: src/application/enterprise_service.k:590@bb1637b70de7
\* anchor outboxTotal: src/application/enterprise_service.k:340@bb1637b70de7
\* anchor outboxDelivered: src/application/enterprise_service.k:380@bb1637b70de7
\* anchor mutationsCount: model-only — exact count of committed source Put/Delete mutations
VARIABLES srcSeq, srcState, tgtSeq, tgtState, repSeq, outboxTotal, outboxDelivered, mutationsCount

vars == <<srcSeq, srcState, tgtSeq, tgtState, repSeq, outboxTotal, outboxDelivered, mutationsCount>>

Init ==
    /\ srcSeq = 0
    /\ srcState = "EMPTY"
    /\ tgtSeq = 0
    /\ tgtState = "EMPTY"
    /\ repSeq = 0
    /\ outboxTotal = 0
    /\ outboxDelivered = 0
    /\ mutationsCount = 0

\* anchor SourcePut: src/application/enterprise_service.k:340-400@bb1637b70de7
SourcePut ==
    /\ srcSeq < MaxSeq
    /\ srcSeq' = srcSeq + 1
    /\ srcState' = "LIVE"
    /\ outboxTotal' = outboxTotal + 1
    /\ mutationsCount' = mutationsCount + 1
    /\ UNCHANGED <<tgtSeq, tgtState, repSeq, outboxDelivered>>

\* anchor SourceDelete: src/application/object_service.k:575-605@bb1637b70de7
SourceDelete ==
    /\ srcSeq < MaxSeq
    /\ srcState = "LIVE"
    /\ srcSeq' = srcSeq + 1
    /\ srcState' = "DELETED"
    /\ outboxTotal' = outboxTotal + 1
    /\ mutationsCount' = mutationsCount + 1
    /\ UNCHANGED <<tgtSeq, tgtState, repSeq, outboxDelivered>>

\* anchor ReplicateLatest: src/application/enterprise_service.k:511-606@bb1637b70de7
ReplicateLatest ==
    /\ repSeq < srcSeq
    /\ tgtSeq' = srcSeq
    /\ tgtState' = srcState
    /\ repSeq' = srcSeq
    /\ UNCHANGED <<srcSeq, srcState, outboxTotal, outboxDelivered, mutationsCount>>

\* anchor DeliverOutboxEvent: src/application/enterprise_service.k:380-405@bb1637b70de7
DeliverOutboxEvent ==
    /\ outboxDelivered < outboxTotal
    /\ outboxDelivered' = outboxDelivered + 1
    /\ UNCHANGED <<srcSeq, srcState, tgtSeq, tgtState, repSeq, outboxTotal, mutationsCount>>

\* anchor Done: model-only — terminal stutter once replication and outbox drain
Done ==
    /\ srcSeq > 0
    /\ repSeq = srcSeq
    /\ outboxDelivered = outboxTotal
    /\ UNCHANGED vars

Next ==
    \/ SourcePut
    \/ SourceDelete
    \/ ReplicateLatest
    \/ DeliverOutboxEvent
    \/ Done

Spec == Init /\ [][Next]_vars

TargetNeverExceedsSourceSeq == tgtSeq <= srcSeq /\ repSeq <= srcSeq
DeletedObjectNeverResurrected == (srcState = "DELETED" /\ repSeq = srcSeq) => tgtState = "DELETED"
OutboxMatchesMutationsAndNeverOverDelivers == outboxTotal = mutationsCount /\ outboxDelivered <= outboxTotal
====
