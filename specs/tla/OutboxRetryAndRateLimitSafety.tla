---- MODULE OutboxRetryAndRateLimitSafety ----
\* sync: 29d46f1fb4f8
\* Promises:
\*  1. NoDuplicateSuccessDelivery: Exponential-backoff outbox retry worker
\*     (raft_ctx::spec_outbox_next_status + enterprise_service::cmd_retry_event_outbox)
\*     never re-delivers an already-Delivered event.
\*  2. DeadLetterOnlyAtMaxAttempts: An outbox event transitions to DeadLetter only after
\*     exhausting MaxAttempts retries.
\*  3. RateLimitBucketNeverNegative: Token-bucket tenant rate limiter (raft_ctx::token_bucket_allow)
\*     keeps tokens strictly within 0..Capacity under arbitrary bursts and refills.

EXTENDS Integers

CONSTANTS MaxAttempts, Capacity

\* anchor status: src/domain/raft_ctx.k:158@29d46f1fb4f8
\* anchor attempts: src/application/enterprise_service.k:425@29d46f1fb4f8
\* anchor deliverSuccessCount: model-only — exact count of HTTP 2xx webhook deliveries
\* anchor webhookOnline: model-only — models remote webhook receiver availability
\* anchor tokens: src/domain/raft_ctx.k:180@29d46f1fb4f8
VARIABLES status, attempts, deliverSuccessCount, webhookOnline, tokens

vars == <<status, attempts, deliverSuccessCount, webhookOnline, tokens>>

Init ==
    /\ status = "Pending"
    /\ attempts = 0
    /\ deliverSuccessCount = 0
    /\ webhookOnline = FALSE
    /\ tokens = Capacity

\* anchor ToggleWebhook: model-only — remote webhook receiver outage / recovery
ToggleWebhook ==
    /\ webhookOnline' = ~webhookOnline
    /\ UNCHANGED <<status, attempts, deliverSuccessCount, tokens>>

\* anchor RetryDelivery: src/application/enterprise_service.k:425-486@29d46f1fb4f8
RetryDelivery ==
    /\ status = "Pending"
    /\ LET nextAtt == attempts + 1
       IN /\ attempts' = nextAtt
          /\ IF webhookOnline
             THEN /\ status' = "Delivered"
                  /\ deliverSuccessCount' = deliverSuccessCount + 1
             ELSE /\ deliverSuccessCount' = deliverSuccessCount
                  /\ status' = IF nextAtt >= MaxAttempts THEN "DeadLetter" ELSE "Pending"
    /\ UNCHANGED <<webhookOnline, tokens>>

\* anchor ConsumeRequest: src/domain/raft_ctx.k:180-200@29d46f1fb4f8
ConsumeRequest ==
    /\ IF tokens > 0
       THEN tokens' = tokens - 1
       ELSE tokens' = 0
    /\ UNCHANGED <<status, attempts, deliverSuccessCount, webhookOnline>>

\* anchor RefillTokens: src/domain/raft_ctx.k:186-194@29d46f1fb4f8
RefillTokens ==
    /\ tokens < Capacity
    /\ tokens' = tokens + 1
    /\ UNCHANGED <<status, attempts, deliverSuccessCount, webhookOnline>>

\* anchor Done: model-only — terminal stutter once outbox reaches terminal state
Done ==
    /\ status \in {"Delivered", "DeadLetter"}
    /\ UNCHANGED vars

Next ==
    \/ ToggleWebhook
    \/ RetryDelivery
    \/ ConsumeRequest
    \/ RefillTokens
    \/ Done

Spec == Init /\ [][Next]_vars

NoDuplicateSuccessDelivery == deliverSuccessCount <= 1 /\ (status = "Delivered" <=> deliverSuccessCount = 1)
DeadLetterOnlyAtMaxAttempts == status = "DeadLetter" => attempts >= MaxAttempts
RateLimitBucketNeverNegative == tokens >= 0 /\ tokens <= Capacity
====
