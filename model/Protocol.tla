------------------------------ MODULE Protocol ------------------------------
EXTENDS Naturals, FiniteSets

\* Keys 1 and 2 have one (xid, MAC) on different WANs. Key 3 is unrelated.
\* A slot holds 0 (free), 1/2 (live LAN), or 3/4 (expired LAN).
\* The capacity is deliberately below the key count to exercise exhaustion.
CONSTANT Capacity
Keys == 1..3
LANs == 1..2
Client(k) == IF k = 3 THEN 2 ELSE 1
WAN(k) == IF k = 2 THEN 2 ELSE 1
Live(v) == v \in LANs
Owner(v) == IF v > 2 THEN v - 2 ELSE v
Busy(t) == {k \in Keys : t[k] # 0}
Current(t) == {k \in Keys : Live(t[k])}
Clean(t) == [k \in Keys |-> IF t[k] > 2 THEN 0 ELSE t[k]]
Empty == [k \in Keys |-> 0]

\* lease is the known DHCP owner of one representative address on LAN 1.
InitialProtocol == [table |-> Empty, lease |-> 0]
ProtocolType(p) == p.table \in [Keys -> 0..4] /\ p.lease \in 0..2
ProtocolSafe(p) == Cardinality(Busy(p.table)) <= Capacity
Open(p, active) == p
Retire(p) == InitialProtocol
Retired(p) == p.table = Empty /\ p.lease = 0
Down(p) == [p EXCEPT !.table = Empty]
Offline(p) == p.table = Empty
ChangeWAN(p, w) ==
    [p EXCEPT !.table = [k \in Keys |-> IF WAN(k) = w THEN 0 ELSE p.table[k]]]
WANChanged(p, n, w) ==
    /\ n.lease = p.lease
    /\ \A k \in Keys : n.table[k] = (IF (k = 2) = (w = 2) THEN 0 ELSE p.table[k])
Configure(p, notify) == p
Configured(p, n, notify) == p = n
ClearOrphan(route) == route
RetainLearned(d, routes) == d.learned
LearningOK(d, n) == n.learned = d.learned
Expunge(p) == [p EXCEPT !.table = Clean(p.table)]
Swept(p, n) ==
    /\ n.lease = p.lease
    /\ \A k \in Keys : n.table[k] = IF Live(p.table[k]) THEN p.table[k] ELSE 0

Result(p, dst) == [state |-> p, dest |-> dst]
Quiet(p) == Result(p, 0)
Requests == [op : {"request", "sendFail"}, key : Keys, lan : LANs]
Replies == [op : {"offer", "ack", "nak", "mismatch", "ackFail"}, key : Keys]
Releases == [op : {"release"}, client : LANs]
Packets == Requests \cup Replies \cup Releases \cup {[op |-> "invalid"]}
Timers == Keys

\* can_track purges expired slots only for a new key under pressure.
Request(p, m) ==
    LET t == p.table
        k == m.key
        live == Live(t[k])
        room == IF ~live /\ Cardinality(Busy(t)) >= Capacity THEN Clean(t) ELSE t
        admit == IF live THEN t[k] = m.lan ELSE Cardinality(Busy(room)) < Capacity
        sent == admit /\ m.op = "request"
        next == IF sent THEN [room EXCEPT ![k] = m.lan] ELSE room
    IN Result([p EXCEPT !.table = next], IF sent THEN 3 ELSE 0)

\* A matching ACK learns before send. A successful final reply consumes
\* siblings on this LAN only. Offers and failed sends leave the request live.
Reply(p, m) ==
    LET k == m.key
        lan == p.table[k]
        matchOK == Live(lan) /\ m.op # "mismatch"
        learn == matchOK /\ lan = 1 /\ m.op \in {"ack", "ackFail"}
        delivered == matchOK /\ m.op # "ackFail"
        final == delivered /\ m.op # "offer"
        next == [j \in Keys |-> IF final /\ Client(j) = Client(k)
                                      /\ Owner(p.table[j]) = lan
                                THEN 0 ELSE p.table[j]]
    IN Result([table |-> next, lease |-> IF learn THEN Client(k) ELSE p.lease],
              IF delivered THEN lan ELSE 0)

Dispatch(p, m) ==
    CASE m.op = "invalid" -> Quiet(p)
      [] m.op = "release" ->
           Quiet(IF p.lease = m.client THEN [p EXCEPT !.lease = 0] ELSE p)
      [] m.op \in {"request", "sendFail"} -> Request(p, m)
      [] OTHER -> Reply(p, m)

\* Compare against live ownership, independently of the lazy purge order.
RequestOK(p, m, out) ==
    LET t == p.table
        k == m.key
        expected == m.op = "request" /\
            (t[k] = m.lan \/ (~Live(t[k]) /\ Cardinality(Current(t)) < Capacity))
    IN /\ out.dest = (IF expected THEN 3 ELSE 0)
       /\ out.state.lease = p.lease
       /\ \A j \in Keys :
              IF j = k /\ expected THEN out.state.table[j] = m.lan
              ELSE IF Live(t[j]) THEN out.state.table[j] = t[j]
                   ELSE out.state.table[j] \in {0, t[j]}

ReplyOK(p, m, out) ==
    LET k == m.key
        src == p.table[k]
        sent == src \in LANs /\ m.op \in {"ack", "nak", "offer"}
        consumed == sent /\ m.op \in {"ack", "nak"}
        learned == src = 1 /\ m.op \in {"ack", "ackFail"}
    IN /\ out.dest = (IF sent THEN src ELSE 0)
       /\ out.state.lease = (IF learned THEN Client(k) ELSE p.lease)
       /\ \A j \in Keys :
           LET clear == consumed /\ ((j = 3) = (k = 3)) /\ p.table[j] \in {src, src + 2}
           IN out.state.table[j] = (IF clear THEN 0 ELSE p.table[j])

PacketOK(p, m, out) ==
    CASE m.op = "invalid" -> out = Quiet(p)
      [] m.op = "release" ->
           /\ out.dest = 0 /\ out.state.table = p.table
           /\ out.state.lease = (IF p.lease # m.client THEN p.lease ELSE 0)
      [] m.op \in {"request", "sendFail"} -> RequestOK(p, m, out)
      [] OTHER -> ReplyOK(p, m, out)

Fire(p, k, up) ==
    Quiet(IF Live(p.table[k]) THEN [p EXCEPT !.table[k] = @ + 2] ELSE p)
TimerOK(p, k, up, out) ==
    /\ out.dest = 0 /\ out.state.lease = p.lease
    /\ Current(out.state.table) = Current(p.table) \ {k}
    /\ \A j \in Keys : Owner(out.state.table[j]) = Owner(p.table[j])
Effect(out) == out.dest
=============================================================================
