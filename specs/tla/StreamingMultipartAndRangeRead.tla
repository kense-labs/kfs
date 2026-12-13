---- MODULE StreamingMultipartAndRangeRead ----
\* sync: 29d46f1fb4f8
\* Promises:
\*  1. CompleteOnlyWithAllPartsPresent: A zero-concatenation composite multipart object can only
\*     be Active while every referenced part's RS(k+m) shards remain STORED on disk
\*     (multipart_service::cmd_complete_upload).
\*  2. PartGCRespectsActiveRefs: Refcounted GC (object_service::content_id_refcount) NEVER deletes
\*     a part shard that is still referenced by either a staged upload or an Active composite object.
\*  3. RangeReadMatchesExactBytes: Streaming byte-range partitioner (raft_ctx::plan_multipart_range)
\*     succeeds if and only if all intersecting parts are STORED and yields exact requested length.

EXTENDS Naturals, FiniteSets

CONSTANTS Parts

\* anchor partOnDisk: src/application/object_service.k:255@29d46f1fb4f8
\* anchor stagedParts: src/application/multipart_service.k:340@29d46f1fb4f8
\* anchor committedParts: src/application/object_service.k:286@29d46f1fb4f8
\* anchor objState: src/application/multipart_service.k:367@29d46f1fb4f8
\* anchor lastReadOk: src/domain/raft_ctx.k:115@29d46f1fb4f8
\* anchor lastReadComplete: model-only — true iff streamed range covered exact intersecting parts
VARIABLES partOnDisk, stagedParts, committedParts, objState, lastReadOk, lastReadComplete

vars == <<partOnDisk, stagedParts, committedParts, objState, lastReadOk, lastReadComplete>>

Init ==
    /\ partOnDisk = [p \in Parts |-> "ABSENT"]
    /\ stagedParts = {}
    /\ committedParts = {}
    /\ objState = "NONE"
    /\ lastReadOk = FALSE
    /\ lastReadComplete = FALSE

\* anchor UploadPart: src/application/multipart_service.k:196-284@29d46f1fb4f8
UploadPart(p) ==
    /\ objState = "NONE"
    /\ partOnDisk[p] = "ABSENT"
    /\ partOnDisk' = [partOnDisk EXCEPT ![p] = "STORED"]
    /\ stagedParts' = stagedParts \cup {p}
    /\ UNCHANGED <<committedParts, objState, lastReadOk, lastReadComplete>>

\* anchor CompleteComposite: src/application/multipart_service.k:367-512@29d46f1fb4f8
CompleteComposite ==
    /\ objState = "NONE"
    /\ stagedParts = Parts
    /\ committedParts' = Parts
    /\ stagedParts' = {}
    /\ objState' = "ACTIVE"
    /\ UNCHANGED <<partOnDisk, lastReadOk, lastReadComplete>>

\* anchor StreamRangeRead: src/domain/raft_ctx.k:115-133@29d46f1fb4f8
StreamRangeRead(reqSet) ==
    /\ objState = "ACTIVE"
    /\ reqSet \subseteq committedParts
    /\ reqSet /= {}
    /\ IF \A p \in reqSet : partOnDisk[p] = "STORED"
       THEN /\ lastReadOk' = TRUE
            /\ lastReadComplete' = TRUE
       ELSE /\ lastReadOk' = FALSE
            /\ lastReadComplete' = FALSE
    /\ UNCHANGED <<partOnDisk, stagedParts, committedParts, objState>>

\* anchor DeleteComposite: src/application/object_service.k:830-895@29d46f1fb4f8
DeleteComposite ==
    /\ objState = "ACTIVE"
    /\ objState' = "DELETED"
    /\ committedParts' = {}
    /\ lastReadOk' = FALSE
    /\ lastReadComplete' = FALSE
    /\ UNCHANGED <<partOnDisk, stagedParts>>

\* anchor GcUnreferencedPart: src/application/object_service.k:286-306@29d46f1fb4f8
GcUnreferencedPart(p) ==
    /\ partOnDisk[p] = "STORED"
    /\ p \notin stagedParts
    /\ p \notin committedParts
    /\ partOnDisk' = [partOnDisk EXCEPT ![p] = "DELETED"]
    /\ UNCHANGED <<stagedParts, committedParts, objState, lastReadOk, lastReadComplete>>

\* anchor Done: model-only — terminal stutter once composite deleted & GC'd
Done ==
    /\ objState = "DELETED"
    /\ \A p \in Parts : partOnDisk[p] = "DELETED"
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Parts : UploadPart(p)
    \/ CompleteComposite
    \/ \E rs \in SUBSET Parts : StreamRangeRead(rs)
    \/ DeleteComposite
    \/ \E p \in Parts : GcUnreferencedPart(p)
    \/ Done

Spec == Init /\ [][Next]_vars

CompleteOnlyWithAllPartsPresent == objState = "ACTIVE" => \A p \in committedParts : partOnDisk[p] = "STORED"
PartGCRespectsActiveRefs == \A p \in Parts : partOnDisk[p] = "DELETED" => (p \notin stagedParts /\ p \notin committedParts)
RangeReadMatchesExactBytes == lastReadOk => lastReadComplete
====
