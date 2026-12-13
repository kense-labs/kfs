---- MODULE DistributedShardAndPoolDecommission ----
\* sync: bb1637b70de7
\* Promises:
\*  1. AlwaysAtLeastOneActivePool: Decommission guard (spec_pool_can_start_decommission) never allows
\*     draining the last Active storage pool.
\*  2. RetiredPoolHasNoObjects: Retirement guard (spec_pool_can_retire) never retires a pool while
\*     any object still resides on it.
\*  3. LiveObjectAlwaysOnValidPool: Every written object always resides on an Active or Draining pool
\*     (never on an Absent or Retired pool).
\*  4. MigrationNeverLosesData: Once written, an object remains durably assigned across pool
\*     expansion, draining, and retirement.

EXTENDS Naturals, FiniteSets

CONSTANTS Pools, Objects, InitPool

\* anchor poolStatus: src/application/enterprise_service.k:117@bb1637b70de7
\* anchor objPool: src/application/object_service.k:275@bb1637b70de7
\* anchor objWritten: model-only — tracks objects that have been durably committed
VARIABLES poolStatus, objPool, objWritten

vars == <<poolStatus, objPool, objWritten>>

ActivePools == {p \in Pools : poolStatus[p] = "Active"}
ObjectsOn(p) == {o \in Objects : objPool[o] = p}

Init ==
    /\ poolStatus = [p \in Pools |-> IF p = InitPool THEN "Active" ELSE "Absent"]
    /\ objPool = [o \in Objects |-> "NONE"]
    /\ objWritten = [o \in Objects |-> FALSE]

\* anchor ExpandPool: src/application/enterprise_service.k:117-146@bb1637b70de7
ExpandPool(p) ==
    /\ poolStatus[p] = "Absent"
    /\ poolStatus' = [poolStatus EXCEPT ![p] = "Active"]
    /\ UNCHANGED <<objPool, objWritten>>

\* anchor PutObjectOnPool: src/application/object_service.k:275-285@bb1637b70de7
PutObjectOnPool(o, p) ==
    /\ ~objWritten[o]
    /\ poolStatus[p] = "Active"
    /\ objPool' = [objPool EXCEPT ![o] = p]
    /\ objWritten' = [objWritten EXCEPT ![o] = TRUE]
    /\ UNCHANGED poolStatus

\* anchor StartDecommission: src/domain/enterprise_ctx.k:660-669@bb1637b70de7
StartDecommission(p) ==
    /\ poolStatus[p] = "Active"
    /\ Cardinality(ActivePools \ {p}) >= 1
    /\ poolStatus' = [poolStatus EXCEPT ![p] = "Draining"]
    /\ UNCHANGED <<objPool, objWritten>>

\* anchor MigrateObject: src/application/enterprise_service.k:204-265@bb1637b70de7
MigrateObject(o, dst) ==
    /\ objWritten[o]
    /\ objPool[o] /= "NONE"
    /\ poolStatus[objPool[o]] = "Draining"
    /\ poolStatus[dst] = "Active"
    /\ objPool' = [objPool EXCEPT ![o] = dst]
    /\ UNCHANGED <<poolStatus, objWritten>>

\* anchor RetirePool: src/domain/enterprise_ctx.k:671-680@bb1637b70de7
RetirePool(p) ==
    /\ poolStatus[p] = "Draining"
    /\ ObjectsOn(p) = {}
    /\ poolStatus' = [poolStatus EXCEPT ![p] = "Retired"]
    /\ UNCHANGED <<objPool, objWritten>>

\* anchor Done: model-only — terminal stutter once at least one object is written
Done ==
    /\ \E o \in Objects : objWritten[o]
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pools : ExpandPool(p)
    \/ \E o \in Objects, p \in Pools : PutObjectOnPool(o, p)
    \/ \E p \in Pools : StartDecommission(p)
    \/ \E o \in Objects, dst \in Pools : MigrateObject(o, dst)
    \/ \E p \in Pools : RetirePool(p)
    \/ Done

Spec == Init /\ [][Next]_vars

AlwaysAtLeastOneActivePool == Cardinality(ActivePools) >= 1
RetiredPoolHasNoObjects == \A p \in Pools : poolStatus[p] = "Retired" => ObjectsOn(p) = {}
LiveObjectAlwaysOnValidPool == \A o \in Objects : objPool[o] /= "NONE" => poolStatus[objPool[o]] \in {"Active", "Draining"}
MigrationNeverLosesData == \A o \in Objects : objWritten[o] => objPool[o] /= "NONE"
====
