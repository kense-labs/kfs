---- MODULE MultipartUploadLifecycle ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. CompleteAndAbortMutuallyExclusive: A multipart uploadId can never both complete into a
\*     committed object AND be aborted (CAS `status='Active' AND version=?` in multipart_service).
\*  2. CompleteRequiresAllDeclaredParts: Completion only commits when every required part
\*     number and ETag matches the staged parts (multipart_ctx::validate_complete_parts).
\*  3. NoOrphanStagingAfterTerminal: Once an upload reaches Completed or Aborted, no new part
\*     can be attached to it and all staging parts are purged (multipart_service::cmd_upload_part).

EXTENDS Naturals, FiniteSets

CONSTANTS Parts, Actors

\* anchor status: src/application/multipart_service.k:384@4e8e6784f01e
\* anchor version: src/application/multipart_service.k:384@4e8e6784f01e
\* anchor stagedParts: src/application/multipart_service.k:254@4e8e6784f01e
\* anchor objectCommitted: src/application/multipart_service.k:416@4e8e6784f01e
\* anchor abortedFlag: src/application/multipart_service.k:450@4e8e6784f01e
\* anchor loadedVer: src/application/multipart_service.k:372@4e8e6784f01e
\* anchor completedWithAllParts: src/domain/multipart_ctx.k:104@4e8e6784f01e
\* anchor pc: model-only — actor progress across part uploads and racing Complete/Abort
VARIABLES status, version, stagedParts, objectCommitted, abortedFlag, loadedVer, completedWithAllParts, pc

vars == <<status, version, stagedParts, objectCommitted, abortedFlag, loadedVer, completedWithAllParts, pc>>

Init ==
    /\ status = "Active"
    /\ version = 1
    /\ stagedParts = {}
    /\ objectCommitted = FALSE
    /\ abortedFlag = FALSE
    /\ loadedVer = [a \in Actors |-> 0]
    /\ completedWithAllParts = FALSE
    /\ pc = [a \in Actors |-> "idle"]

\* anchor UploadPart: src/application/multipart_service.k:196-285@4e8e6784f01e
UploadPart(p) ==
    /\ status = "Active"
    /\ p \notin stagedParts
    /\ stagedParts' = stagedParts \union {p}
    /\ UNCHANGED <<status, version, objectCommitted, abortedFlag, loadedVer, completedWithAllParts, pc>>

\* anchor LoadForFinalize: src/application/multipart_service.k:326-341@4e8e6784f01e
LoadForFinalize(a) ==
    /\ pc[a] = "idle"
    /\ status = "Active"
    /\ loadedVer' = [loadedVer EXCEPT ![a] = version]
    /\ pc' = [pc EXCEPT ![a] = "ready"]
    /\ UNCHANGED <<status, version, stagedParts, objectCommitted, abortedFlag, completedWithAllParts>>

\* anchor CompleteUploadCas: src/application/multipart_service.k:383-420@4e8e6784f01e
CompleteUploadCas(a) ==
    /\ pc[a] = "ready"
    /\ IF status = "Active" /\ version = loadedVer[a] /\ stagedParts = Parts
       THEN /\ status' = "Completed"
            /\ version' = version + 1
            /\ objectCommitted' = TRUE
            /\ completedWithAllParts' = (stagedParts = Parts)
            /\ stagedParts' = {}
            /\ pc' = [pc EXCEPT ![a] = "done"]
       ELSE /\ UNCHANGED <<status, version, objectCommitted, completedWithAllParts, stagedParts>>
            /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<abortedFlag, loadedVer>>

\* anchor AbortUploadCas: src/application/multipart_service.k:449-475@4e8e6784f01e
AbortUploadCas(a) ==
    /\ pc[a] = "ready"
    /\ IF status = "Active" /\ version = loadedVer[a]
       THEN /\ status' = "Aborted"
            /\ version' = version + 1
            /\ abortedFlag' = TRUE
            /\ stagedParts' = {}
            /\ pc' = [pc EXCEPT ![a] = "done"]
       ELSE /\ UNCHANGED <<status, version, abortedFlag, stagedParts>>
            /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<objectCommitted, loadedVer, completedWithAllParts>>

\* anchor RejectLateUpload: model-only — late UploadPart sees terminal status and rejects
RejectLateUpload(a) ==
    /\ pc[a] = "idle"
    /\ status /= "Active"
    /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<status, version, stagedParts, objectCommitted, abortedFlag, loadedVer, completedWithAllParts>>

\* anchor Done: model-only — all actors finished (completed, aborted, or rejected)
Done ==
    /\ \A a \in Actors : pc[a] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Parts : UploadPart(p)
    \/ \E a \in Actors :
         \/ LoadForFinalize(a)
         \/ CompleteUploadCas(a)
         \/ AbortUploadCas(a)
         \/ RejectLateUpload(a)
    \/ Done

Spec == Init /\ [][Next]_vars

CompleteAndAbortMutuallyExclusive == ~(objectCommitted /\ abortedFlag)
CompleteRequiresAllDeclaredParts == objectCommitted => completedWithAllParts
NoOrphanStagingAfterTerminal == (status \in {"Completed", "Aborted"}) => stagedParts = {}
====
