---- MODULE EncryptionEnvelopeAndKeyRotation ----
\* sync: 4e8e6784f01e
\* Promises:
\*  1. NoPlaintextShardPersisted: When SSE-S3 or SSE-C is active, stored shard payload format
\*     is always "encrypted" and never "plaintext" (sse_cipher::encrypt_sse_s3 / encrypt_sse_c).
\*  2. TamperAlwaysRejected: Any bitflip tampering of ciphertext or envelope tag fails
\*     constant-time HMAC verification (sse_cipher::decrypt_sse_s3 / decrypt_sse_c).
\*  3. SsecKeyNeverPersisted: In SSE-C mode, metadata never stores the raw customer key; a wrong
\*     customer key always fails decryption (object_service::cmd_put_object + decrypt_object_bytes).
\*  4. RotationPreservesReadability: Online SSE-S3 key rotation (k1 -> k2) re-encrypts shards
\*     atomically and decrypting with the new active key always returns the exact original plaintext
\*     (admin_service::cmd_rotate_sse_key).

EXTENDS Naturals

CONSTANTS Keys, KeyIds, Plaintexts

\* anchor sseMode: src/application/object_service.k:226@4e8e6784f01e
\* anchor storedFormat: src/infrastructure/sse_cipher.k:82@4e8e6784f01e
\* anchor storedPlaintext: model-only — original plaintext written by client
\* anchor storedKey: src/infrastructure/sse_cipher.k:94@4e8e6784f01e
\* anchor storedKeyId: src/application/object_service.k:235@4e8e6784f01e
\* anchor persistedCustomerKey: src/application/object_service.k:380@4e8e6784f01e
\* anchor tampered: model-only — models ciphertext/header bitflip on disk
\* anchor lastDecryptOk: src/infrastructure/sse_cipher.k:140@4e8e6784f01e
\* anchor lastDecryptVal: src/infrastructure/sse_cipher.k:151@4e8e6784f01e
\* anchor lastDecryptKey: model-only — key supplied on last decrypt attempt
\* anchor rotated: src/application/admin_service.k:294@4e8e6784f01e
VARIABLES sseMode, storedFormat, storedPlaintext, storedKey, storedKeyId,
          persistedCustomerKey, tampered, lastDecryptOk, lastDecryptVal, lastDecryptKey, rotated

vars == <<sseMode, storedFormat, storedPlaintext, storedKey, storedKeyId,
          persistedCustomerKey, tampered, lastDecryptOk, lastDecryptVal, lastDecryptKey, rotated>>

Init ==
    /\ sseMode = "NONE"
    /\ storedFormat = "empty"
    /\ storedPlaintext = "NONE"
    /\ storedKey = "NONE"
    /\ storedKeyId = "NONE"
    /\ persistedCustomerKey = "NONE"
    /\ tampered = FALSE
    /\ lastDecryptOk = FALSE
    /\ lastDecryptVal = "NONE"
    /\ lastDecryptKey = "NONE"
    /\ rotated = FALSE

\* anchor PutSseS3: src/infrastructure/sse_cipher.k:82-110@4e8e6784f01e
PutSseS3(pt, k, kid) ==
    /\ storedFormat = "empty"
    /\ sseMode' = "SSE-S3"
    /\ storedFormat' = "encrypted"
    /\ storedPlaintext' = pt
    /\ storedKey' = k
    /\ storedKeyId' = kid
    /\ persistedCustomerKey' = "NONE"
    /\ tampered' = FALSE
    /\ UNCHANGED <<lastDecryptOk, lastDecryptVal, lastDecryptKey, rotated>>

\* anchor PutSseC: src/infrastructure/sse_cipher.k:185-204@4e8e6784f01e
PutSseC(pt, k) ==
    /\ storedFormat = "empty"
    /\ sseMode' = "SSE-C"
    /\ storedFormat' = "encrypted"
    /\ storedPlaintext' = pt
    /\ storedKey' = k
    /\ storedKeyId' = "NONE"
    /\ persistedCustomerKey' = "NONE"
    /\ tampered' = FALSE
    /\ UNCHANGED <<lastDecryptOk, lastDecryptVal, lastDecryptKey, rotated>>

\* anchor RotateSseS3Key: src/application/admin_service.k:294-375@4e8e6784f01e
RotateSseS3Key(newK, newKid) ==
    /\ sseMode = "SSE-S3"
    /\ storedFormat = "encrypted"
    /\ ~tampered
    /\ ~rotated
    /\ newK /= storedKey
    /\ newKid /= storedKeyId
    /\ storedKey' = newK
    /\ storedKeyId' = newKid
    /\ rotated' = TRUE
    /\ lastDecryptOk' = FALSE
    /\ lastDecryptVal' = "NONE"
    /\ lastDecryptKey' = "NONE"
    /\ UNCHANGED <<sseMode, storedFormat, storedPlaintext, persistedCustomerKey, tampered>>

\* anchor TamperShard: model-only — adversary flips a bit in stored encrypted shard
TamperShard ==
    /\ storedFormat = "encrypted"
    /\ ~tampered
    /\ tampered' = TRUE
    /\ lastDecryptOk' = FALSE
    /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<sseMode, storedFormat, storedPlaintext, storedKey, storedKeyId, persistedCustomerKey, lastDecryptKey, rotated>>

\* anchor DecryptObject: src/infrastructure/sse_cipher.k:121-155@4e8e6784f01e
DecryptObject(k, kid) ==
    /\ storedFormat = "encrypted"
    /\ lastDecryptKey' = k
    /\ IF ~tampered /\ k = storedKey /\ (sseMode = "SSE-C" \/ kid = storedKeyId)
       THEN /\ lastDecryptOk' = TRUE
            /\ lastDecryptVal' = storedPlaintext
       ELSE /\ lastDecryptOk' = FALSE
            /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<sseMode, storedFormat, storedPlaintext, storedKey, storedKeyId, persistedCustomerKey, tampered, rotated>>

\* anchor Done: model-only — terminal stutter once object written
Done ==
    /\ storedFormat = "encrypted"
    /\ UNCHANGED vars

Next ==
    \/ \E pt \in Plaintexts, k \in Keys, kid \in KeyIds : PutSseS3(pt, k, kid)
    \/ \E pt \in Plaintexts, k \in Keys : PutSseC(pt, k)
    \/ \E nk \in Keys, nkid \in KeyIds : RotateSseS3Key(nk, nkid)
    \/ TamperShard
    \/ \E k \in Keys, kid \in KeyIds : DecryptObject(k, kid)
    \/ Done

Spec == Init /\ [][Next]_vars

NoPlaintextShardPersisted == storedFormat /= "plaintext"
TamperAlwaysRejected == tampered => ~lastDecryptOk
SsecKeyNeverPersisted == persistedCustomerKey = "NONE" /\ (lastDecryptOk => lastDecryptKey = storedKey)
RotationPreservesReadability == lastDecryptOk => lastDecryptVal = storedPlaintext
====
