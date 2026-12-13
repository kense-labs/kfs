---- MODULE ObjectCASAndVersioning ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. IfNoneMatchAtMostOneWinner: Concurrent PutObject requests with If-None-Match:* on the
\*     same key produce at most one 200 OK winner; all losing racers receive 412 PreconditionFailed
\*     (object_ctx::eval_conditional_write + object_service::cmd_put_object inside BEGIN IMMEDIATE).
\*  2. ExactlyOneCurrentVersion: At every reachable state, at most one object version row for a
\*     given key has is_latest = TRUE (object_service::cmd_put_object demotion + insert).
\*  3. MonotonicObjectSeq: Global object sequence (kfs_seq) advances strictly monotonically by 1
\*     per committed mutation and never advances on 412 CAS conflicts (schema::next_seq).
\*  4. OutboxMatchesCommittedMutations: Transactional outbox records strictly equal committed
\*     object mutations (bucket_service::commit_uow).

EXTENDS Naturals, FiniteSets

CONSTANTS Writers

\* anchor latestCount: src/application/object_service.k:331@4e8e6784f01e
\* anchor keyExists: src/application/object_service.k:274@4e8e6784f01e
\* anchor globalSeq: src/infrastructure/schema.k:155@4e8e6784f01e
\* anchor outboxCount: src/application/bucket_service.k:23@4e8e6784f01e
\* anchor committedOps: src/application/object_service.k:360@4e8e6784f01e
\* anchor winners: src/application/object_service.k:277@4e8e6784f01e
\* anchor pc: model-only — writer progress across shard staging -> SQLite BEGIN IMMEDIATE CAS
VARIABLES latestCount, keyExists, globalSeq, outboxCount, committedOps, winners, pc

vars == <<latestCount, keyExists, globalSeq, outboxCount, committedOps, winners, pc>>

Init ==
    /\ latestCount = 0
    /\ keyExists = FALSE
    /\ globalSeq = 1
    /\ outboxCount = 0
    /\ committedOps = 0
    /\ winners = {}
    /\ pc = [w \in Writers |-> "init"]

\* anchor StageShards: src/application/object_service.k:243@4e8e6784f01e
StageShards(w) ==
    /\ pc[w] = "init"
    /\ pc' = [pc EXCEPT ![w] = "staged"]
    /\ UNCHANGED <<latestCount, keyExists, globalSeq, outboxCount, committedOps, winners>>

\* anchor PutIfNoneMatchTx: src/application/object_service.k:277-396@4e8e6784f01e
PutIfNoneMatchTx(w) ==
    /\ pc[w] = "staged"
    /\ IF ~keyExists
       THEN /\ keyExists' = TRUE
            /\ latestCount' = 1
            /\ globalSeq' = globalSeq + 1
            /\ outboxCount' = outboxCount + 1
            /\ committedOps' = committedOps + 1
            /\ winners' = winners \union {w}
            /\ pc' = [pc EXCEPT ![w] = "won"]
       ELSE /\ UNCHANGED <<keyExists, latestCount, globalSeq, outboxCount, committedOps, winners>>
            /\ pc' = [pc EXCEPT ![w] = "precond_412"]

\* anchor OverwriteVersionedTx: src/application/object_service.k:331-428@4e8e6784f01e
OverwriteVersionedTx(w) ==
    /\ pc[w] = "won"
    /\ keyExists
    /\ latestCount' = 1
    /\ globalSeq' = globalSeq + 1
    /\ outboxCount' = outboxCount + 1
    /\ committedOps' = committedOps + 1
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<keyExists, winners>>

\* anchor Accept412: model-only — losing writer observes HTTP 412 PreconditionFailed
Accept412(w) ==
    /\ pc[w] = "precond_412"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<latestCount, keyExists, globalSeq, outboxCount, committedOps, winners>>

\* anchor Done: model-only — all writers completed
Done ==
    /\ \A w \in Writers : pc[w] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Writers :
         \/ StageShards(w)
         \/ PutIfNoneMatchTx(w)
         \/ OverwriteVersionedTx(w)
         \/ Accept412(w)
    \/ Done

Spec == Init /\ [][Next]_vars

IfNoneMatchAtMostOneWinner == Cardinality(winners) <= 1
ExactlyOneCurrentVersion == IF keyExists THEN latestCount = 1 ELSE latestCount = 0
MonotonicObjectSeq == globalSeq = 1 + committedOps
OutboxMatchesCommittedMutations == outboxCount = committedOps
====
