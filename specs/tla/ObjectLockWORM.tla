---- MODULE ObjectLockWORM ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. ComplianceNeverDeletedBeforeExpiry: An object locked in COMPLIANCE mode cannot be
\*     physically deleted before retainUntil, even with governance bypass enabled
\*     (object_ctx::worm_can_delete).
\*  2. ComplianceRetentionNeverShortened: While COMPLIANCE retention is active, retainUntil
\*     can only be extended and mode can never be downgraded to GOVERNANCE
\*     (object_ctx::worm_update_retention).
\*  3. LegalHoldBlocksAllDeletes: While legalHold is ON, no physical deletion can succeed even
\*     after retention expiry or with governance bypass (object_ctx::worm_can_delete).

EXTENDS Naturals

CONSTANTS MaxTime

\* anchor mode: src/domain/object_ctx.k:223@4e8e6784f01e
\* anchor retainUntil: src/domain/object_ctx.k:223@4e8e6784f01e
\* anchor maxComplianceUntil: model-only — tracks highest committed COMPLIANCE retainUntil timestamp
\* anchor legalHold: src/application/object_service.k:946@4e8e6784f01e
\* anchor deleted: src/application/object_service.k:634@4e8e6784f01e
\* anchor nowTime: model-only — discrete monotonic wall clock
\* anchor deletedWhileCompliance: model-only — records if deletion ever occurred before COMPLIANCE expiry
\* anchor deletedWhileLegalHold: model-only — records if deletion ever occurred while LegalHold=ON
VARIABLES mode, retainUntil, maxComplianceUntil, legalHold, deleted, nowTime, deletedWhileCompliance, deletedWhileLegalHold

vars == <<mode, retainUntil, maxComplianceUntil, legalHold, deleted, nowTime, deletedWhileCompliance, deletedWhileLegalHold>>

Init ==
    /\ mode \in {"COMPLIANCE", "GOVERNANCE"}
    /\ retainUntil = 2
    /\ maxComplianceUntil = IF mode = "COMPLIANCE" THEN 2 ELSE 0
    /\ legalHold \in {TRUE, FALSE}
    /\ deleted = FALSE
    /\ nowTime = 0
    /\ deletedWhileCompliance = FALSE
    /\ deletedWhileLegalHold = FALSE

\* anchor TickClock: model-only — advances monotonic wall clock up to MaxTime
TickClock ==
    /\ nowTime < MaxTime
    /\ nowTime' = nowTime + 1
    /\ UNCHANGED <<mode, retainUntil, maxComplianceUntil, legalHold, deleted, deletedWhileCompliance, deletedWhileLegalHold>>

\* anchor SetLegalHold: src/application/object_service.k:946-967@4e8e6784f01e
SetLegalHold(on) ==
    /\ ~deleted
    /\ legalHold /= on
    /\ legalHold' = on
    /\ UNCHANGED <<mode, retainUntil, maxComplianceUntil, deleted, nowTime, deletedWhileCompliance, deletedWhileLegalHold>>

\* anchor UpdateRetention: src/domain/object_ctx.k:246-271@4e8e6784f01e
UpdateRetention(newMode, newUntil, bypass) ==
    /\ ~deleted
    /\ newUntil > nowTime
    /\ newUntil <= MaxTime
    /\ IF mode = "COMPLIANCE" /\ retainUntil > nowTime
       THEN /\ newMode = "COMPLIANCE"
            /\ newUntil >= retainUntil
       ELSE IF mode = "GOVERNANCE" /\ retainUntil > nowTime /\ newUntil < retainUntil
            THEN bypass
            ELSE TRUE
    /\ mode' = newMode
    /\ retainUntil' = newUntil
    /\ maxComplianceUntil' = IF newMode = "COMPLIANCE" /\ newUntil > maxComplianceUntil
                             THEN newUntil ELSE maxComplianceUntil
    /\ UNCHANGED <<legalHold, deleted, nowTime, deletedWhileCompliance, deletedWhileLegalHold>>

\* anchor AttemptDelete: src/domain/object_ctx.k:223-240@4e8e6784f01e
AttemptDelete(bypass) ==
    /\ ~deleted
    /\ ~legalHold
    /\ ~(mode = "COMPLIANCE" /\ retainUntil > nowTime)
    /\ ~(mode = "GOVERNANCE" /\ retainUntil > nowTime /\ ~bypass)
    /\ deleted' = TRUE
    /\ deletedWhileCompliance' = (mode = "COMPLIANCE" /\ retainUntil > nowTime)
    /\ deletedWhileLegalHold' = legalHold
    /\ UNCHANGED <<mode, retainUntil, maxComplianceUntil, legalHold, nowTime>>

\* anchor Done: model-only — terminal stutter once clock reached MaxTime and object deleted
Done ==
    /\ deleted
    /\ nowTime = MaxTime
    /\ UNCHANGED vars

Next ==
    \/ TickClock
    \/ \E on \in {TRUE, FALSE} : SetLegalHold(on)
    \/ \E m \in {"COMPLIANCE", "GOVERNANCE"}, u \in 1..MaxTime, bp \in {TRUE, FALSE} :
         UpdateRetention(m, u, bp)
    \/ \E bp \in {TRUE, FALSE} : AttemptDelete(bp)
    \/ Done

Spec == Init /\ [][Next]_vars

ComplianceNeverDeletedBeforeExpiry == ~deletedWhileCompliance
ComplianceRetentionNeverShortened ==
    (maxComplianceUntil > nowTime) => (mode = "COMPLIANCE" /\ retainUntil >= maxComplianceUntil)
LegalHoldBlocksAllDeletes == ~deletedWhileLegalHold
====
