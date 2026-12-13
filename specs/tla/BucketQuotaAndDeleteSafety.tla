---- MODULE BucketQuotaAndDeleteSafety ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. QuotaNeverExceeded: Committed live bytes in a quota-enforced bucket never exceed
\*     hardQuota across concurrent PUT/overwrite/DELETE (bucket_ctx::spec_quota_allows).
\*  2. NonEmptyBucketNeverDeleted: A bucket with >= 1 live objects or >= 1 active multipart
\*     uploads can never be deleted (bucket_ctx::spec_bucket_empty_for_delete + cmd_delete_bucket).
\*  3. QuotaLedgerMatchesLiveBytes: The bucket's authoritative usedBytes ledger strictly equals
\*     the sum of live object sizes at every reachable state (object_service::cmd_put_object + cmd_delete_object).

EXTENDS Naturals, FiniteSets

CONSTANTS Keys, HardQuota, Sizes

\* anchor bucketExists: src/application/bucket_service.k:171@4e8e6784f01e
\* anchor objSize: src/application/object_service.k:305@4e8e6784f01e
\* anchor usedBytes: src/application/object_service.k:400@4e8e6784f01e
\* anchor activeMpus: src/application/bucket_service.k:194@4e8e6784f01e
\* anchor opsLeft: model-only — bounds total operations for finite exhaustive exploration
VARIABLES bucketExists, objSize, usedBytes, activeMpus, opsLeft

vars == <<bucketExists, objSize, usedBytes, activeMpus, opsLeft>>

RECURSIVE SumKeys(_)
SumKeys(S) ==
    IF S = {} THEN 0
    ELSE LET k == CHOOSE x \in S : TRUE
         IN objSize[k] + SumKeys(S \ {k})

LiveKeyCount == Cardinality({ k \in Keys : objSize[k] > 0 })

Init ==
    /\ bucketExists = TRUE
    /\ objSize = [k \in Keys |-> 0]
    /\ usedBytes = 0
    /\ activeMpus = 0
    /\ opsLeft = 4

\* anchor PutOrOverwriteObject: src/application/object_service.k:305-417@4e8e6784f01e
PutOrOverwriteObject(k, sz) ==
    /\ bucketExists
    /\ opsLeft > 0
    /\ LET delta == sz - objSize[k]
       IN /\ usedBytes + delta <= HardQuota
          /\ objSize' = [objSize EXCEPT ![k] = sz]
          /\ usedBytes' = usedBytes + delta
          /\ opsLeft' = opsLeft - 1
    /\ UNCHANGED <<bucketExists, activeMpus>>

\* anchor DeleteObjectRefund: src/application/object_service.k:659-667@4e8e6784f01e
DeleteObjectRefund(k) ==
    /\ bucketExists
    /\ opsLeft > 0
    /\ objSize[k] > 0
    /\ usedBytes' = usedBytes - objSize[k]
    /\ objSize' = [objSize EXCEPT ![k] = 0]
    /\ opsLeft' = opsLeft - 1
    /\ UNCHANGED <<bucketExists, activeMpus>>

\* anchor StartMpu: src/application/multipart_service.k:149-185@4e8e6784f01e
StartMpu ==
    /\ bucketExists
    /\ opsLeft > 0
    /\ activeMpus < 1
    /\ activeMpus' = activeMpus + 1
    /\ opsLeft' = opsLeft - 1
    /\ UNCHANGED <<bucketExists, objSize, usedBytes>>

\* anchor FinishMpu: src/application/multipart_service.k:449-475@4e8e6784f01e
FinishMpu ==
    /\ bucketExists
    /\ activeMpus > 0
    /\ activeMpus' = activeMpus - 1
    /\ UNCHANGED <<bucketExists, objSize, usedBytes, opsLeft>>

\* anchor DeleteBucketSafe: src/application/bucket_service.k:171-225@4e8e6784f01e
DeleteBucketSafe ==
    /\ bucketExists
    /\ LiveKeyCount = 0
    /\ activeMpus = 0
    /\ bucketExists' = FALSE
    /\ UNCHANGED <<objSize, usedBytes, activeMpus, opsLeft>>

\* anchor Done: model-only — terminal stutter once bucket deleted or ops budget exhausted
Done ==
    /\ (~bucketExists \/ opsLeft = 0)
    /\ UNCHANGED vars

Next ==
    \/ \E k \in Keys, sz \in Sizes : PutOrOverwriteObject(k, sz)
    \/ \E k \in Keys : DeleteObjectRefund(k)
    \/ StartMpu
    \/ FinishMpu
    \/ DeleteBucketSafe
    \/ Done

Spec == Init /\ [][Next]_vars

QuotaNeverExceeded == usedBytes <= HardQuota
NonEmptyBucketNeverDeleted == (~bucketExists) => (LiveKeyCount = 0 /\ activeMpus = 0)
QuotaLedgerMatchesLiveBytes == usedBytes = SumKeys(Keys)
====
