---- MODULE StsSessionAndKmsEnvelope ----
\* sync: bb1637b70de7
\* Promises:
\*  1. ExpiredOrRevokedStsNeverAuthenticates: STS credential verification (spec_sts_session_valid)
\*     always rejects unissued, revoked, or expired temporary tokens.
\*  2. KmsUnreachableFailsClosed: When external KMS (Vault Transit) is unreachable, SSE-KMS
\*     encryption and decryption fail closed (peer_rpc::kms_wrap_dek / kms_unwrap_dek).
\*  3. TamperedKmsEnvelopeFailsClosed: Any modification to the wrapped DEK or ciphertext fails
\*     HMAC-SHA256 verification (sse_cipher::decrypt_sse_kms).

EXTENDS Naturals

CONSTANTS MaxTime

\* anchor stsIssued: src/application/enterprise_service.k:918@bb1637b70de7
\* anchor stsRevoked: src/application/enterprise_service.k:997@bb1637b70de7
\* anchor stsExpiresAt: src/domain/enterprise_ctx.k:683@bb1637b70de7
\* anchor nowTime: model-only — discrete wall-clock seconds
\* anchor lastAuthOk: src/application/enterprise_service.k:966@bb1637b70de7
\* anchor kmsOnline: src/infrastructure/peer_rpc.k:243@bb1637b70de7
\* anchor kmsStored: src/infrastructure/sse_cipher.k:245@bb1637b70de7
\* anchor kmsTampered: model-only — models wrapped DEK or ciphertext corruption on disk
\* anchor lastDecryptOk: src/infrastructure/sse_cipher.k:279@bb1637b70de7
VARIABLES stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk,
          kmsOnline, kmsStored, kmsTampered, lastDecryptOk

vars == <<stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk,
          kmsOnline, kmsStored, kmsTampered, lastDecryptOk>>

Init ==
    /\ stsIssued = FALSE
    /\ stsRevoked = FALSE
    /\ stsExpiresAt = 0
    /\ nowTime = 0
    /\ lastAuthOk = FALSE
    /\ kmsOnline = TRUE
    /\ kmsStored = FALSE
    /\ kmsTampered = FALSE
    /\ lastDecryptOk = FALSE

\* anchor IssueStsSession: src/application/enterprise_service.k:918-962@bb1637b70de7
IssueStsSession(ttl) ==
    /\ ~stsIssued
    /\ ttl \in 1..MaxTime
    /\ nowTime + ttl <= MaxTime
    /\ stsIssued' = TRUE
    /\ stsRevoked' = FALSE
    /\ stsExpiresAt' = nowTime + ttl
    /\ lastAuthOk' = FALSE
    /\ UNCHANGED <<nowTime, kmsOnline, kmsStored, kmsTampered, lastDecryptOk>>

\* anchor AdvanceClock: model-only — monotonic time tick
AdvanceClock ==
    /\ nowTime < MaxTime
    /\ nowTime' = nowTime + 1
    /\ lastAuthOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, kmsOnline, kmsStored, kmsTampered, lastDecryptOk>>

\* anchor RevokeStsSession: src/application/enterprise_service.k:997-1004@bb1637b70de7
RevokeStsSession ==
    /\ stsIssued
    /\ ~stsRevoked
    /\ stsRevoked' = TRUE
    /\ lastAuthOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsExpiresAt, nowTime, kmsOnline, kmsStored, kmsTampered, lastDecryptOk>>

\* anchor AuthenticateSts: src/domain/enterprise_ctx.k:683-691@bb1637b70de7
AuthenticateSts ==
    /\ IF stsIssued /\ ~stsRevoked /\ nowTime <= stsExpiresAt
       THEN lastAuthOk' = TRUE
       ELSE lastAuthOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, nowTime, kmsOnline, kmsStored, kmsTampered, lastDecryptOk>>

\* anchor ToggleKmsHealth: model-only — external Vault Transit outage / recovery
ToggleKmsHealth ==
    /\ kmsOnline' = ~kmsOnline
    /\ lastDecryptOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk, kmsStored, kmsTampered>>

\* anchor PutKmsObject: src/infrastructure/peer_rpc.k:243-290@bb1637b70de7
PutKmsObject ==
    /\ ~kmsStored
    /\ kmsOnline
    /\ kmsStored' = TRUE
    /\ kmsTampered' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk, kmsOnline, lastDecryptOk>>

\* anchor TamperKmsEnvelope: model-only — flips wrapped DEK or ciphertext byte on disk
TamperKmsEnvelope ==
    /\ kmsStored
    /\ ~kmsTampered
    /\ kmsTampered' = TRUE
    /\ lastDecryptOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk, kmsOnline, kmsStored>>

\* anchor DecryptKmsObject: src/infrastructure/sse_cipher.k:279-304@bb1637b70de7
DecryptKmsObject ==
    /\ kmsStored
    /\ IF kmsOnline /\ ~kmsTampered
       THEN lastDecryptOk' = TRUE
       ELSE lastDecryptOk' = FALSE
    /\ UNCHANGED <<stsIssued, stsRevoked, stsExpiresAt, nowTime, lastAuthOk, kmsOnline, kmsStored, kmsTampered>>

\* anchor Done: model-only — terminal stutter
Done ==
    /\ stsIssued
    /\ kmsStored
    /\ UNCHANGED vars

Next ==
    \/ \E ttl \in 1..MaxTime : IssueStsSession(ttl)
    \/ AdvanceClock
    \/ RevokeStsSession
    \/ AuthenticateSts
    \/ ToggleKmsHealth
    \/ PutKmsObject
    \/ TamperKmsEnvelope
    \/ DecryptKmsObject
    \/ Done

Spec == Init /\ [][Next]_vars

ExpiredOrRevokedStsNeverAuthenticates == (~stsIssued \/ stsRevoked \/ nowTime > stsExpiresAt) => ~lastAuthOk
KmsUnreachableFailsClosed == (~kmsOnline) => ~lastDecryptOk
TamperedKmsEnvelopeFailsClosed == kmsTampered => ~lastDecryptOk
====
