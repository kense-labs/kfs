---- MODULE RaftMetadataConsensus ----
\* sync: 29d46f1fb4f8
\* Promises (Raft Figure 3 Safety Properties):
\*  1. ElectionSafety: At most one Leader can be elected in any given term
\*     (raft_ctx::spec_raft_can_grant_vote + raft_service::handle_request_vote).
\*  2. LogMatching: If two logs contain an entry with the same index and term, then the entries
\*     carry the exact same command (raft_ctx::spec_raft_append_entries_ok).
\*  3. LeaderCompleteness: Any committed log entry is present in the log of every current Leader
\*     (log up-to-date check + current-term majority commit rule raft_ctx::calc_commit_index).
\*  4. StateMachineSafety: No two nodes ever commit/apply different commands at the same log index.

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Nodes, MaxTerm, MaxLogLen, Cmds

\* anchor currentTerm: src/application/raft_service.k:290@29d46f1fb4f8
\* anchor votedFor: src/domain/raft_ctx.k:45@29d46f1fb4f8
\* anchor role: src/application/raft_service.k:16@29d46f1fb4f8
\* anchor votesGranted: model-only — set of voters that granted votes to candidate n in currentTerm[n]
\* anchor log: src/application/raft_service.k:328@29d46f1fb4f8
\* anchor commitIndex: src/domain/raft_ctx.k:78@29d46f1fb4f8
VARIABLES currentTerm, votedFor, role, votesGranted, log, commitIndex

vars == <<currentTerm, votedFor, role, votesGranted, log, commitIndex>>

Quorum == (Cardinality(Nodes) \div 2) + 1
LastTerm(n) == IF Len(log[n]) = 0 THEN 0 ELSE log[n][Len(log[n])].term
LastIndex(n) == Len(log[n])

LogUpToDate(cand, voter) ==
    \/ LastTerm(cand) > LastTerm(voter)
    \/ (LastTerm(cand) = LastTerm(voter) /\ LastIndex(cand) >= LastIndex(voter))

Init ==
    /\ currentTerm = [n \in Nodes |-> 0]
    /\ votedFor = [n \in Nodes |-> "NONE"]
    /\ role = [n \in Nodes |-> "Follower"]
    /\ votesGranted = [n \in Nodes |-> {}]
    /\ log = [n \in Nodes |-> <<>>]
    /\ commitIndex = [n \in Nodes |-> 0]

\* anchor StartElection: src/application/raft_service.k:567-590@29d46f1fb4f8
StartElection(n) ==
    /\ currentTerm[n] < MaxTerm
    /\ role[n] /= "Leader"
    /\ currentTerm' = [currentTerm EXCEPT ![n] = currentTerm[n] + 1]
    /\ role' = [role EXCEPT ![n] = "Candidate"]
    /\ votedFor' = [votedFor EXCEPT ![n] = n]
    /\ votesGranted' = [votesGranted EXCEPT ![n] = {n}]
    /\ UNCHANGED <<log, commitIndex>>

\* anchor GrantVote: src/domain/raft_ctx.k:45-59@29d46f1fb4f8
GrantVote(voter, cand) ==
    /\ voter /= cand
    /\ role[cand] = "Candidate"
    /\ currentTerm[cand] >= currentTerm[voter]
    /\ (currentTerm[cand] > currentTerm[voter] \/ votedFor[voter] \in {"NONE", cand})
    /\ LogUpToDate(cand, voter)
    /\ currentTerm' = [currentTerm EXCEPT ![voter] = currentTerm[cand]]
    /\ votedFor' = [votedFor EXCEPT ![voter] = cand]
    /\ role' = [role EXCEPT ![voter] = "Follower"]
    /\ votesGranted' = [votesGranted EXCEPT ![cand] = votesGranted[cand] \cup {voter}]
    /\ UNCHANGED <<log, commitIndex>>

\* anchor BecomeLeader: src/application/raft_service.k:610-621@29d46f1fb4f8
BecomeLeader(n) ==
    /\ role[n] = "Candidate"
    /\ Cardinality(votesGranted[n]) >= Quorum
    /\ role' = [role EXCEPT ![n] = "Leader"]
    /\ UNCHANGED <<currentTerm, votedFor, votesGranted, log, commitIndex>>

\* anchor ClientPropose: src/application/raft_service.k:540-564@29d46f1fb4f8
ClientPropose(l, c) ==
    /\ role[l] = "Leader"
    /\ Len(log[l]) < MaxLogLen
    /\ log' = [log EXCEPT ![l] = Append(log[l], [term |-> currentTerm[l], cmd |-> c])]
    /\ UNCHANGED <<currentTerm, votedFor, role, votesGranted, commitIndex>>

\* anchor ReplicateEntry: src/domain/raft_ctx.k:64-72@29d46f1fb4f8
ReplicateEntry(l, f) ==
    /\ l /= f
    /\ role[l] = "Leader"
    /\ currentTerm[l] >= currentTerm[f]
    /\ Len(log[l]) > Len(log[f])
    /\ LET prevIdx == Len(log[f])
           prevOk == (prevIdx = 0) \/ (log[f][prevIdx].term = log[l][prevIdx].term)
       IN IF prevOk
          THEN /\ log' = [log EXCEPT ![f] = Append(log[f], log[l][prevIdx + 1])]
               /\ currentTerm' = [currentTerm EXCEPT ![f] = currentTerm[l]]
               /\ role' = [role EXCEPT ![f] = "Follower"]
               /\ votedFor' = IF currentTerm[l] > currentTerm[f] THEN [votedFor EXCEPT ![f] = "NONE"] ELSE votedFor
               /\ UNCHANGED <<votesGranted, commitIndex>>
          ELSE /\ log' = [log EXCEPT ![f] = SubSeq(log[f], 1, prevIdx - 1)]
               /\ currentTerm' = [currentTerm EXCEPT ![f] = currentTerm[l]]
               /\ role' = [role EXCEPT ![f] = "Follower"]
               /\ votedFor' = IF currentTerm[l] > currentTerm[f] THEN [votedFor EXCEPT ![f] = "NONE"] ELSE votedFor
               /\ UNCHANGED <<votesGranted, commitIndex>>

\* anchor LeaderAdvanceCommit: src/domain/raft_ctx.k:78-99@29d46f1fb4f8
LeaderAdvanceCommit(l) ==
    /\ role[l] = "Leader"
    /\ \E idx \in (commitIndex[l] + 1)..Len(log[l]) :
        /\ log[l][idx].term = currentTerm[l]
        /\ Cardinality({n \in Nodes : Len(log[n]) >= idx /\ log[n][idx] = log[l][idx]}) >= Quorum
        /\ commitIndex' = [commitIndex EXCEPT ![l] = idx]
    /\ UNCHANGED <<currentTerm, votedFor, role, votesGranted, log>>

\* anchor FollowerAdvanceCommit: src/application/raft_service.k:396-403@29d46f1fb4f8
FollowerAdvanceCommit(l, f) ==
    /\ l /= f
    /\ role[l] = "Leader"
    /\ currentTerm[l] >= currentTerm[f]
    /\ commitIndex[l] > commitIndex[f]
    /\ LET newC == IF commitIndex[l] <= Len(log[f]) THEN commitIndex[l] ELSE Len(log[f])
       IN /\ newC > commitIndex[f]
          /\ log[f][newC].term = log[l][newC].term
          /\ commitIndex' = [commitIndex EXCEPT ![f] = newC]
    /\ UNCHANGED <<currentTerm, votedFor, role, votesGranted, log>>

\* anchor Done: model-only — terminal stutter once committed or bounded MaxTerm horizon reached
Done ==
    /\ (\E n \in Nodes : commitIndex[n] > 0) \/ (\E m \in Nodes : currentTerm[m] = MaxTerm)
    /\ UNCHANGED vars

Next ==
    \/ \E n \in Nodes : StartElection(n)
    \/ \E v, c \in Nodes : GrantVote(v, c)
    \/ \E n \in Nodes : BecomeLeader(n)
    \/ \E l \in Nodes, c \in Cmds : ClientPropose(l, c)
    \/ \E l, f \in Nodes : ReplicateEntry(l, f)
    \/ \E l \in Nodes : LeaderAdvanceCommit(l)
    \/ \E l, f \in Nodes : FollowerAdvanceCommit(l, f)
    \/ Done

Spec == Init /\ [][Next]_vars

ElectionSafety ==
    \A n1, n2 \in Nodes :
        (role[n1] = "Leader" /\ role[n2] = "Leader" /\ currentTerm[n1] = currentTerm[n2]) => n1 = n2

LogMatching ==
    \A n1, n2 \in Nodes, i \in 1..MaxLogLen :
        (i <= Len(log[n1]) /\ i <= Len(log[n2]) /\ log[n1][i].term = log[n2][i].term)
        => log[n1][i].cmd = log[n2][i].cmd

LeaderCompleteness ==
    \A l, n \in Nodes, i \in 1..MaxLogLen :
        (role[l] = "Leader" /\ i <= commitIndex[n] /\ i <= Len(log[n]) /\ currentTerm[l] >= log[n][i].term)
        => (i <= Len(log[l]) /\ log[l][i] = log[n][i])

StateMachineSafety ==
    \A n1, n2 \in Nodes, i \in 1..MaxLogLen :
        (i <= commitIndex[n1] /\ i <= commitIndex[n2]) => log[n1][i] = log[n2][i]
====
