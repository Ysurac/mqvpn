---------------------------- MODULE MqvpnPathTable ----------------------------
\* SPDX-License-Identifier: Apache-2.0
\* Copyright (c) 2026 mp0rta and mqvpn contributors
\*
\* The mqvpn client's path table: NSlots slots, each the FSM of
\* PathSlotFsm.tla (its Step reused unchanged), inside the environment of
\* MqvpnPathSlot.tla widened to the table. What the table adds over the one
\* slot: the primary slot and its rotation on reconnect, the id-keyed
\* delivery of xquic's path-removed notification, and xquic's rule that the
\* only xquic-ACTIVE path never goes on a surviving connection (a local
\* abandon or the path idle timeout refuses it, a peer's abandon of it
\* closes the connection), now stated against the other slots instead of
\* approximated. Per-slot actions take the slot index. Comments that would
\* repeat MqvpnPathSlot.tla are left out; read that module for the per-slot
\* reasoning.
\*
\* Handler map (src/mqvpn_client.c):
\*   ApiConnect                  mqvpn_client_connect from IDLE ->
\*                               cli_start_connection (primary bootstrap)
\*   EnvIdReady                  cb_ready_to_create_path
\*   EnvIdWatchdog               tick_path_id_watchdog's retry: the passes of
\*                               cb_ready_to_create_path without the
\*                               notification. Its close is one of the
\*                               EnvConnClose steps, which ConnCloseCap
\*                               bounds
\*   EnvIdGrant                  xquic: a path id becomes usable
\*   EnvIdRevoke                 xquic: the peer retires the connection id
\*                               that made it usable
\*   EnvTunnelReady*             cli_connect_ip_on_body (primary validated,
\*                               xqc_conn_mark_path_standby,
\*                               client_release_path_hold)
\*   EnvEstablish                mqvpn_client_set_tun_active
\*   EnvConnClose*               cb_h3_conn_close (any close; also the
\*                               handshake watchdog's and the path ID
\*                               watchdog's, tick_path_id_watchdog)
\*   EnvConnIdleTimeout          cb_h3_conn_close after xquic's idle timeout
\*   EnvReconnectSame/Forward/Wrap
\*                               tick_reconnect or mqvpn_client_connect from
\*                               RECONNECTING: client_reset_paths_for_reconnect
\*                               (client_next_primary_idx), then
\*                               cli_start_connection
\*   ApiDisconnectWhileReconnecting  mqvpn_client_disconnect
\*   ActivatePending (operator)  activate_pending_paths, run inside
\*                               EnvIdReady, EnvIdWatchdog, ApiAdd* and
\*                               EnvTunnelReady
\*   ReactivateWaiting (operator)
\*                               reactivate_waiting_paths, run inside
\*                               EnvIdReady and EnvIdWatchdog only
\*   EnvRetryFire                tick_drive_retry_timer
\*   EnvValidationPoll*          tick_check_all_validations
\*   EnvStableConfirm            path_fsm_tick_confirm_stable
\*                               (src/path_state_machine.c)
\*   ApiManualReactivate         mqvpn_client_reactivate_path
\*   DeliverRemoval              cb_path_removed -> find_path_by_xqc_id
\*   ApiAddFresh/ApiAddReuse     mqvpn_client_add_path
\*   ApiDrop                     mqvpn_client_on_platform_path_dropped
\*   ApiRemove                   mqvpn_client_remove_path
\*   DeliverReleaseCurrent/Stale mqvpn_client_on_platform_path_released
\*   EnvDestroy                  mqvpn_client_destroy
\*   EnvXqc*, EnvPathIdleReap*, EnvPathIdleSpend, EnvQuietRearm,
\*   PlatformRelease, PlatformDupRelease
\*                               xquic and the platform (no client handler)
\*
\* Some actions are split by outcome so that TLC's per-action coverage shows
\* whether a configuration reached it, with no extra state: ApiAdd by
\* whether the slot was used before, EnvReconnect by the direction the
\* primary moves, DeliverRelease by whether the handle is the slot's current
\* one, EnvTunnelReady by the mark of a backup bootstrap path,
\* EnvValidationPoll by its target, EnvConnClose by whether a refused
\* abandon found xquic closing (EnvConnCloseClosing), and the path idle
\* reap by whether the path is a quiet standby (EnvPathIdleReap,
\* EnvPathIdleReapSiblingFailing). Where such an action is fair, the whole
\* action is, except that of the close and the reap only
\* EnvConnCloseClosing and EnvPathIdleReap are fair.
\*
\* Backup classification has two clocks. xquic records a path's app status
\* (xqcStandby) when the path is created (create_xquic_path) and when the
\* tunnel-ready handler marks the bootstrap path standby; the client picks
\* the slot's ACTIVE or STANDBY target later, at validation
\* (tick_check_all_validations). Both ask client_path_is_backup (IsBackup),
\* whose answer under backup_fec changes for every slot once any path is
\* added with MQVPN_PATH_FLAG_BACKUP. StandbyAgrees compares the two. Not
\* modelled: the peer's PATH_STATUS frames, which also set the app status.
\*
\* Abstraction: a drop or remove is one step together with the engine pass
\* that xquic runs inside it. When xqc_conn_close_path accepts the abandon
\* it runs xqc_engine_conn_logic at once (unless the engine is already
\* running), before mqvpn_client_remove_path and
\* mqvpn_client_on_platform_path_dropped dispatch the slot's event; neither
\* touches c->conn after the call. Of the callbacks that pass can deliver,
\* the ones that change slots are cb_ready_to_create_path (EnvIdReady),
\* cb_path_removed for a path whose draining time is over (DeliverRemoval),
\* cb_path_removed for another path that xqc_timer_path_idle_timeout
\* closes in the pass, with no draining time, and the tunnel response
\* (EnvTunnelReady*). Each sees the slot as it was before the drop, so
\* each equals its action taken just before the drop. Two decisions xquic
\* makes in the pass read state the abandon changed. The standby mark of
\* an abandoned bootstrap path applies or fails (EnvTunnelReadyMarked,
\* EnvTunnelReadyMarkFails). The idle timeout closes another ACTIVE path
\* only while a third is ACTIVE, the abandoned one no longer counting:
\* that is EnvXqcRemoveActive, or for an orphan EnvPathIdleReap or
\* EnvPathIdleReapSiblingFailing, then DeliverRemoval, all before the drop,
\* which may still abandon beside the third path; the removal and the
\* drop's event change different slots. The rest of what xquic changes
\* alone in the pass (a validation timeout or a send error, which start a
\* draining time; the connection idle timeout) reaches the client through
\* later callbacks. formal/README.md (Abstractions) lists the callbacks.
\*
\* Not modelled: a connect with no path at all
\* (cli_start_connection skips its attached check when n_paths is 0); every
\* connect here needs an attached primary. The peer's retirement of a
\* connection id that is in use is left out too. So is a closing window
\* that only a drop xquic would refuse anyway finds (DropLike): what the
\* client does in it, such as an activation refused with -XQC_CLOSING after
\* the drop of the only xquic-ACTIVE path, is not explored.

EXTENDS Naturals

CONSTANTS
  NSlots,           \* table size (MQVPN_MAX_PATHS in production)
  MaxRetries,       \* PATH_RECREATE_MAX_RETRIES (6 in production, shrunk here)
  MaxIncarnations,  \* bound on add_path calls per slot
  MaxXqcIds,        \* the xquic path ids TypeOK allows (0..MaxXqcIds)
  ConnCloseCap,     \* bound on arbitrary connection closes (EnvConnClose*)
  AbandonCap,       \* bound on spontaneous and peer abandons, shared by
                    \* the slots
  DupReleaseCap,    \* bound on duplicated / late release calls
  MaxReuses,        \* bound on adds into a used slot, over all slots
  Scheds,           \* the schedulers Init may pick (a subset of SchedKinds)
  AddFlags          \* the MQVPN_PATH_FLAG_BACKUP values an add may carry
                    \* (a subset of BOOLEAN)

Fsm == INSTANCE PathSlotFsm

Slots  == 1..NSlots
Incs   == 0..MaxIncarnations
XqcIds == 0..MaxXqcIds

SchedKinds == {"failover", "backup_fec", "other"}

ASSUME /\ Scheds \subseteq SchedKinds /\ Scheds # {}
       /\ AddFlags \subseteq BOOLEAN /\ AddFlags # {}

ConnStates == {"Idle", "Connecting", "TunnelReady", "Established",
               "Reconnecting", "Closed"}
ConnUp == {"Connecting", "TunnelReady", "Established"}

\* path_entry_init. A slot never added stays FreshSlot; unused slots are the
\* highest ones, so the table needs no n_paths.
FreshSlot == [state |-> "ClosedFree", attached |-> FALSE, live |-> FALSE,
              released |-> TRUE, xqcId |-> Fsm!NULL, retries |-> 0,
              retryArmed |-> FALSE, stableArmed |-> FALSE]

VARIABLES
  \* --- per slot (functions on Slots) ---
  slot,          \* the abstract path_entry_t (PathSlotFsm record)
  opsSet,        \* p->ops.send != NULL
  inc,           \* ghost: current incarnation (0: never added)
  lastInc,       \* ghost: incarnation of the event that last changed the
                 \* slot. No event name: no property reads one, and TLC's
                 \* trace names the action
  releaseCount,  \* ghost: finalisations per incarnation
  xqcSideActive, \* the slot's xquic path is ACTIVE on the xquic side
  backupFlag,    \* p->flags & MQVPN_PATH_FLAG_BACKUP, chosen by each add
  xqcStandby,    \* the app status xquic records for the slot's path is
                 \* STANDBY. Read only for a slot that is ACTIVE or STANDBY
                 \* (StandbyAgrees) or xquic-ACTIVE (QuietStandby)
  \* --- connection ---
  primary,       \* c->primary_path_idx (a slot index)
  conn, mpReady, mp, mpCredit, closeCount,
  closing,       \* xquic is closing the connection (conn_state >= CLOSING)
                 \* and the client has not had cb_h3_conn_close yet. The
                 \* model enters this window only when a drop observes it:
                 \* a refused abandon sets it (DropLike), and the close it
                 \* stands for then follows as EnvConnCloseClosing; every
                 \* other close is one step (EnvConnClose). Meanwhile
                 \* xquic creates no path (Attempt), delivers no ready
                 \* notification or tunnel response, validates no path and
                 \* wakes no quiet standby
  sched,         \* c->config.scheduler: "failover", "backup_fec" or "other"
                 \* (every scheduler for which
                 \* mqvpn_sched_secondary_standby is false); never changes
  backupFlagSeen, \* c->backup_flag_seen: set by the first flagged add, never
                  \* cleared, not even by a reconnect
  \* --- abstract xquic ---
  pendingXqcRemoval, \* <<id, slot, incarnation>>: closed in xquic, removal
                     \* not yet delivered. Slot and incarnation are ghost:
                     \* cb_path_removed looks up the id only
  nextXqcId,     \* the next fresh xquic path id. xquic numbers path ids
                 \* per connection: the bootstrap path is id 0, later
                 \* paths take fresh ids from 1 up, and no id is reused
                 \* within the connection. ConnDown discards the dead
                 \* connection's xquic state, this counter included, so
                 \* UniqueLiveIds also catches a slot that keeps a dead
                 \* connection's id across a reconnect, once the new
                 \* connection hands that id out again
  abandonCount,
  idleSpent,     \* xquic path ids whose path idle timer expired with nothing
                 \* left to re-arm it (EnvPathIdleSpend); an id leaves when
                 \* its path is closed (QueueRemoval)
  idAvail,       \* xqc_conn_get_available_path_id would succeed (the peer's
                 \* path-id limit and its ACK of our connection ids)
  notifyArmed,   \* XQC_CONN_FLAG_MP_WAIT_MP_READY: xquic calls
                 \* ready_to_create_path_notify once, when it is set and a
                 \* path id is usable, and clears it
  \* --- path-id waiting ---
  waitMask,      \* c->wait_path_id_mask, as a set of slots
  maskTouched,   \* ghost: the slots whose wait bit this step was entitled
                 \* to change (an attempt on the slot, a reset, a reuse by
                 \* add, or the drain finding the slot no longer eligible)
  waitRefused,   \* ghost: the slots whose manual reactivation this step was
                 \* refused for want of a path id
  \* --- platform ---
  releaseObligations, pendingRelease, \* handles <<slot, incarnation>>
  dupCount,
  \* --- client config and the post-request hold ---
  reqSched, hold,
  destroyed

perSlot == <<slot, opsSet, inc, lastInc, releaseCount, xqcSideActive,
             backupFlag, xqcStandby>>
connV   == <<primary, conn, mpReady, mp, mpCredit, closeCount, closing,
             reqSched, hold, sched, backupFlagSeen>>
xqcV    == <<pendingXqcRemoval, nextXqcId, abandonCount, idleSpent>>
platV   == <<releaseObligations, pendingRelease, dupCount>>
idV     == <<idAvail, notifyArmed, waitMask, maskTouched, waitRefused>>
vars    == <<perSlot, connV, xqcV, platV, idV, destroyed>>

--------------------------------------------------------------------------------
\* Helpers

NoCtx == [result |-> "-", newId |-> Fsm!NULL, target |-> "-",
          reached |-> FALSE]

Fire(i, ev, ctx) ==
  /\ slot' = [slot EXCEPT ![i] = Fsm!Step(@, ev, ctx).slot]
  /\ lastInc' = [lastInc EXCEPT ![i] = inc[i]]

Bootstrapped(s) == [s EXCEPT !.xqcId = 0, !.live = TRUE, !.state = "Validating"]

Removing(i) == \E e \in pendingXqcRemoval : e[2] = i

\* xquic closes slot i's path; the removal is delivered later. The path's
\* idle-timer mark goes with it: xquic reuses no path id within a
\* connection, so nothing would read the mark again.
QueueRemoval(i) ==
  /\ pendingXqcRemoval' = pendingXqcRemoval \cup {<<slot[i].xqcId, i, inc[i]>>}
  /\ idleSpent' = idleSpent \ {slot[i].xqcId}

\* xquic's active_path_count >= 2, seen from slot i.
OtherActive(i) == \E j \in Slots \ {i} : xqcSideActive[j]

\* xqc_conn_close_path and xqc_timer_path_idle_timeout never close the only
\* xquic-ACTIVE path, and close nothing on a connection without multipath.
Closable(i) == mp /\ (~xqcSideActive[i] \/ OtherActive(i))

\* client_path_is_backup over a path's flag, the connection's
\* backup_flag_seen and whether the path is the bootstrap one.
Backup(flag, seen, bootstrap) ==
  CASE sched = "other"               -> FALSE
    [] sched = "failover" \/ seen    -> flag
    [] OTHER                         -> ~bootstrap
IsBackup(i, bootstrap) == Backup(backupFlag[i], backupFlagSeen, bootstrap)

\* xqc_path_is_quiet_standby (mqvpn leaves standby_path_probe_timeout at 0,
\* mqvpn_conn_settings.c): the path is xquic-ACTIVE and STANDBY and another
\* path works. enable_multipath is implied: a slot is xqcStandby only on a
\* multipath connection. xqc_path_has_working_primary counts another path
\* that is xquic-ACTIVE, not STANDBY, not FROZEN, without a socket error and
\* below XQC_PATH_REQUEUE_PTO_THRESH PTOs in a row. The model has no PTO
\* count or socket error, so QuietStandby only says that such a sibling
\* exists in the states the model has; whether it is still working is left
\* open (EnvPathIdleReapSiblingFailing). FROZEN is never set: mqvpn calls
\* no xqc_conn_mark_path_frozen, and a peer's frame that would set it is not
\* modelled (the mqvpn server sends none).
\*
\* xqcStandby is the status set by this end. The peer's PATH_STATUS frames
\* also set it (xqc_process_path_status_frame); the mqvpn server sends
\* none, since it calls no xqc_conn_mark_path_* function, and a peer that
\* does is not modelled.
QuietStandby(i) ==
  /\ xqcSideActive[i]
  /\ xqcStandby[i]
  /\ \E j \in Slots \ {i} : xqcSideActive[j] /\ ~xqcStandby[j]

Orphan(i) ==
  /\ slot[i].state = "ClosedDropped"
  /\ slot[i].live
  /\ ~Removing(i)
  /\ conn \in ConnUp

\* The actions that leave path ids, the notification and the wait mask alone.
IdFrame ==
  /\ UNCHANGED <<idAvail, notifyArmed, waitMask>>
  /\ maskTouched' = {}
  /\ waitRefused' = {}

\* Activations are threaded through a record, so that one step can run them
\* over several slots in index order. T0(armed) is the current state, with
\* the notification's flag as given; Commit writes a record back. inc,
\* bflag and bseen are read only (the add path passes the new incarnation
\* and flags in, so that its pass classifies with them).
T0(armed) ==
  [slot |-> slot, lastInc |-> lastInc, inc |-> inc, mask |-> waitMask,
   idAvail |-> idAvail, nextId |-> nextXqcId, xqcAct |-> xqcSideActive,
   bflag |-> backupFlag, bseen |-> backupFlagSeen, xstb |-> xqcStandby,
   armed |-> armed, touched |-> {}, refused |-> {}, stop |-> FALSE]

Commit(t) ==
  /\ slot' = t.slot
  /\ lastInc' = t.lastInc
  /\ waitMask' = t.mask
  /\ idAvail' = t.idAvail
  /\ nextXqcId' = t.nextId
  /\ xqcSideActive' = t.xqcAct
  /\ xqcStandby' = t.xstb
  /\ notifyArmed' = t.armed
  /\ maskTouched' = t.touched
  /\ waitRefused' = t.refused

FireT(t, i, ev, ctx) ==
  [t EXCEPT !.slot[i] = Fsm!Step(@, ev, ctx).slot, !.lastInc[i] = t.inc[i]]

ReactEligible(s) ==   \* reactivate_slot_eligible
  /\ ~s.live
  /\ s.attached
  /\ s.state \in {"ClosedRecoverable", "CreateWait", "Degraded"}

\* One xqc_conn_create_path call for slot i, with result r when xquic has a
\* path id and more = whether it has another one after a success. Without a
\* path id xquic refuses (-XQC_EMP_NO_AVAIL_PATH_ID) and arms the ready
\* notification (xqc_conn_create_path), and a pass stops. kind:
\*   "pending" client_activate_path: no event on a refusal (the slot stays
\*             PENDING) and no wait bit written (activate_via_xquic_classify
\*             is not used)
\*   "retry"   tick_drive_retry_timer: activate_via_xquic_classify with
\*             requested 0, so a refusal is a TRANSIENT retry and sets no bit
\*   "manual"  mqvpn_client_reactivate_path: requested 1, so a refusal sets
\*             the bit; the event still goes out with TRANSIENT (a no-op)
\*   "drain"   reactivate_waiting_paths: as "manual", but no event on a
\*             refusal
\* activate_via_xquic_classify clears the bit on any other outcome. Every
\* kind goes through create_xquic_path, which creates the path STANDBY when
\* client_path_is_backup(c, p, 0) holds at that moment, and which also
\* keeps the record of refusals that tick_path_id_watchdog reads; the model
\* keeps none of it (EnvIdWatchdog).
\* PERMANENT (-XQC_EMP_CREATE_PATH) may consume the id: xqc_path_init can
\* fail after xqc_path_create has marked the id's connection ids used.
\* It also stands for failures of xqc_path_create before that, which keep
\* the id; more, which may be TRUE, covers both. TRANSIENT results come
\* before the id is looked up and keep it. While xquic is closing, every
\* call fails that way (-XQC_CLOSING) and arms nothing: the client fires
\* the kind's event with TRANSIENT, clears the bit (every kind but
\* "pending") and goes on with the pass.
Attempt(t, i, kind, r, more) ==
  LET ev  == CASE kind = "pending" -> "ACTIVATE"
               [] kind = "retry"   -> "RETRY"
               [] OTHER            -> "MANUAL_REACTIVATE"
      req == kind \in {"manual", "drain"}
      t1  == [t EXCEPT !.touched = @ \cup {i}]
  IN IF closing
     THEN FireT(IF kind = "pending" THEN t1 ELSE [t1 EXCEPT !.mask = @ \ {i}],
                i, ev, [NoCtx EXCEPT !.result = "TRANSIENT"])
     ELSE IF ~t.idAvail
     THEN LET t2 == [t1 EXCEPT !.armed = TRUE, !.stop = TRUE,
                               !.mask = IF req THEN @ \cup {i} ELSE @,
                               !.refused = IF req THEN @ \cup {i} ELSE @]
          IN IF kind \in {"retry", "manual"}
             THEN FireT(t2, i, ev, [NoCtx EXCEPT !.result = "TRANSIENT"])
             ELSE t2
     ELSE LET t2 == IF kind = "pending" THEN t1
                    ELSE [t1 EXCEPT !.mask = @ \ {i}]
          IN IF r = "OK"
             THEN [FireT(t2, i, ev, [NoCtx EXCEPT !.result = "OK",
                                                  !.newId = t.nextId])
                     EXCEPT !.nextId = @ + 1, !.xqcAct[i] = FALSE,
                            !.idAvail = more,
                            !.xstb[i] = Backup(t.bflag[i], t.bseen, FALSE)]
             ELSE LET t3 == FireT(t2, i, ev, [NoCtx EXCEPT !.result = r])
                  IN IF r = "PERMANENT"
                     THEN [t3 EXCEPT !.idAvail = more]
                     ELSE t3

\* activate_pending_paths: every PENDING slot in index order, until a
\* refusal. r and more are chosen once per step, one entry per slot.
RECURSIVE PendFrom(_, _, _, _)
PendFrom(t, k, r, more) ==
  IF k > NSlots \/ t.stop THEN t
  ELSE PendFrom(IF t.slot[k].state = "Pending"
                THEN Attempt(t, k, "pending", r[k], more[k])
                ELSE t,
                k + 1, r, more)
ActivatePending(t, r, more) == PendFrom(t, 1, r, more)

\* reactivate_waiting_paths: every slot in the mask in index order, until a
\* refusal; a slot no longer eligible loses its bit and is skipped.
\* No committed configuration reaches the drain stopping before a later
\* waiting slot: that needs a slot that takes the last id, a refused
\* waiting slot and a later one, none of them live, beside the xquic-ACTIVE
\* path that keeps the connection up, so four slots. Two rules are not told
\* apart by any property of this model either: that the add path runs only
\* the pending pass, and that the drain runs only when the pending pass did
\* not stop (in EnvIdReady and EnvIdWatchdog alike). The C slot sequences
\* (tests/test_path_table_seq.c) check them:
\* seq_add_runs_only_the_pending_pass,
\* seq_pending_refusal_skips_the_waiting_pass (EnvIdReady) and
\* seq_path_id_watchdog_pending_refusal_skips_waiting (EnvIdWatchdog),
\* and that the watchdog runs both passes when the first does not stop,
\* seq_path_id_watchdog_retries_both_passes.
RECURSIVE WaitFrom(_, _, _, _)
WaitFrom(t, k, r, more) ==
  IF k > NSlots \/ t.stop THEN t
  ELSE IF k \notin t.mask THEN WaitFrom(t, k + 1, r, more)
  ELSE IF ~ReactEligible(t.slot[k])
       THEN WaitFrom([t EXCEPT !.mask = @ \ {k}, !.touched = @ \cup {k}],
                     k + 1, r, more)
       ELSE WaitFrom(Attempt(t, k, "drain", r[k], more[k]), k + 1, r, more)
ReactivateWaiting(t, r, more) == WaitFrom(t, 1, r, more)

\* One attempt outside a pass (retry, manual reactivation).
Activation(i, kind) ==
  \E r \in Fsm!Results, more \in BOOLEAN :
    Commit(Attempt(T0(notifyArmed), i, kind, r, more))

ConnDown ==
  /\ conn' \in {"Reconnecting", "Closed"}
  /\ closing' = FALSE
  /\ pendingXqcRemoval' = {}
  /\ idleSpent' = {}
  /\ xqcSideActive' = [i \in Slots |-> FALSE]
  /\ nextXqcId' = 1

\* client_next_primary_idx over the slots s: the first slot after from, in
\* cyclic order, that is attached and whose status (the FSM's projection)
\* is not CLOSED; from itself if there is none. The C loop runs over
\* n_paths, the model's over every slot: the slots beyond n_paths are
\* FreshSlot, never attached, so both pick the same slot.
Eligible(s, i) == s[i].attached /\ Fsm!Projection(s[i].state) # "CLOSED"
NextPrimary(s, from) ==
  LET order == [k \in Slots |-> ((from - 1 + k) % NSlots) + 1]
      hits  == {k \in Slots : Eligible(s, order[k])}
  IN IF hits = {} THEN from
     ELSE order[CHOOSE k \in hits : \A m \in hits : k <= m]

--------------------------------------------------------------------------------
\* Connection

ApiConnect ==
  /\ ~destroyed
  /\ conn = "Idle"
  /\ slot[primary].attached
  /\ slot' = [slot EXCEPT ![primary] = Bootstrapped(@)]
  /\ lastInc' = [lastInc EXCEPT ![primary] = inc[primary]]
  /\ conn' = "Connecting"
  /\ xqcSideActive' = [xqcSideActive EXCEPT ![primary] = TRUE]
  /\ xqcStandby' = [xqcStandby EXCEPT ![primary] = FALSE] \* AVAILABLE
  /\ hold' = reqSched
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, primary, mpReady, mp,
                 mpCredit, closeCount, closing, reqSched, sched, backupFlagSeen,
                 xqcV, platV, destroyed>>
  /\ IdFrame

\* The peer makes a path id usable. Ids belong to a connection, so only
\* while one is up.
EnvIdGrant ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ mp /\ mpCredit /\ ~idAvail
  /\ idAvail' = TRUE
  /\ UNCHANGED <<perSlot, connV, xqcV, platV, notifyArmed, waitMask,
                 destroyed>>
  /\ maskTouched' = {}
  /\ waitRefused' = {}

\* The peer retires the unused connection id of ours that made the next
\* path id usable, and xqc_conn_get_available_path_id fails until one is
\* usable again (EnvIdGrant). Nothing is armed or delivered.
EnvIdRevoke ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ mp /\ idAvail
  /\ idAvail' = FALSE
  /\ UNCHANGED <<perSlot, connV, xqcV, platV, notifyArmed, waitMask,
                 destroyed>>
  /\ maskTouched' = {}
  /\ waitRefused' = {}

\* cb_ready_to_create_path, delivered only when armed and an id is usable
\* (xqc_engine_process_conn), which disarms it, and never once xquic is
\* closing: xqc_engine_process_conn then returns before the delivery. With
\* the hold set it only records readiness; otherwise the pending slots go
\* first, and the waiting reactivations only if they left an id. A refusal
\* in either pass re-arms. The callback also clears the time and flags of
\* the record that the path ID watchdog keeps (EnvIdWatchdog), which the
\* model does not have; path_id_refused_mask loses a slot's bit only on
\* that slot's own attempt with another outcome, or on an add that fills
\* the slot (mqvpn_client_add_path).
EnvIdReady ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ ~closing
  /\ mp
  /\ notifyArmed /\ idAvail
  /\ mpReady' = TRUE
  /\ IF hold
     THEN Commit(T0(FALSE))
     ELSE \E r \in [Slots -> Fsm!Results], more \in [Slots -> BOOLEAN] :
            LET t1 == ActivatePending(T0(FALSE), r, more)
            IN Commit(IF t1.stop THEN t1 ELSE ReactivateWaiting(t1, r, more))
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, primary, conn, mp,
                 mpCredit, closeCount, closing, reqSched, hold, sched,
                 backupFlagSeen, pendingXqcRemoval, abandonCount, idleSpent,
                 platV, destroyed>>

\* The retry of tick_path_id_watchdog: the two passes of EnvIdReady, run by
\* the tick with no notification (so nothing is disarmed), when multipath
\* is ready, on a multipath connection, with no hold, and while the
\* notification is armed. The C watchdog retries only while its record of
\* a refusal for want of a path id is set (path_id_blocked_since_us), and
\* that implies the notification is armed: xqc_conn_create_path sets
\* XQC_CONN_FLAG_MP_WAIT_MP_READY before each -XQC_EMP_NO_AVAIL_PATH_ID
\* return, and xqc_engine_process_conn clears the flag only to deliver
\* ready_to_create_path_notify, whose callback (cb_ready_to_create_path)
\* clears the record; a new connection starts with a new record. The C
\* watchdog runs the retry once per wait, PATH_ID_GRANT_TIMEOUT_US after
\* the first refusal, while a refused slot still waits
\* (client_waits_for_path_id), and skips it when a refusal at or past
\* that time has already marked the wait as exhausted. The model keeps
\* none of that record (path_id_blocked_since_us, path_id_refused_mask,
\* path_id_retried, path_ids_exhausted), so it may run the retry at any
\* moment of a connection that is up with the notification armed, any
\* number of times: a superset of the code's retries, at no cost in
\* variables. The superset is sound for the safety properties. For the
\* liveness ones it adds behaviours and no fairness, so it can only add
\* counterexamples (each to be checked against the once-per-wait rule),
\* never remove one, and the liveness results do not rest on the retry.
\* Not fair: no liveness property needs it, since the fair grant and the
\* strongly fair notification already offer every waiting slot a path
\* id, and a fair retry that runs at any moment would rescue a pass that
\* stopped too early. Neither the tick nor the passes look at xquic's
\* closing state, so the retry may also run while xquic is closing
\* (Attempt's closing branch). The watchdog's other half, the close of a
\* connection whose server grants no path id, is one of the arbitrary
\* closes (EnvConnClose, at most ConnCloseCap of them; a configuration
\* with ConnCloseCap 0 has none); with reconnect off it only logs, which
\* changes no modelled state.
\* Most states the retry is enabled in have no usable path id: no attempt
\* then reads r or more (Attempt reads them only with a path id and not
\* closing, and a pass that starts without one never gets one), so a
\* single choice gives the same successors at a fraction of TLC's work.
EnvIdWatchdog ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ mp /\ mpReady /\ ~hold
  /\ notifyArmed
  /\ LET read == idAvail /\ ~closing IN
     \E r \in IF read THEN [Slots -> Fsm!Results]
               ELSE {[k \in Slots |-> "OK"]},
        more \in IF read THEN [Slots -> BOOLEAN]
                  ELSE {[k \in Slots |-> FALSE]} :
       LET t1 == ActivatePending(T0(TRUE), r, more)
       IN Commit(IF t1.stop THEN t1 ELSE ReactivateWaiting(t1, r, more))
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, primary, conn, mpReady,
                 mp, mpCredit, closeCount, closing, reqSched, hold, sched,
                 backupFlagSeen, pendingXqcRemoval, abandonCount, idleSpent,
                 platV, destroyed>>

\* The bootstrap path in the primary slot is validated here. When it is a
\* backup, xqc_conn_mark_path_standby marks it STANDBY in xquic and the
\* target is STANDBY; when that fails (always without multipath:
\* -XQC_EMP_NOT_SUPPORT_MP) xquic keeps it AVAILABLE and the target is
\* ACTIVE. The hold release then activates the pending slots in the same
\* call when multipath is ready (client_release_path_hold). The response is
\* read only by xqc_process_read_streams, which xqc_engine_process_conn
\* skips once xquic is closing, so the mark's own refusal then
\* (-XQC_CLOSING) is never reached.
BootPrimary == /\ slot[primary].state = "Validating"
               /\ slot[primary].attached
               /\ slot[primary].xqcId = 0

TunnelReady(marked) ==
  /\ ~destroyed
  /\ ~closing
  /\ conn = "Connecting"
  /\ conn' = "TunnelReady"
  /\ LET t0 == IF BootPrimary
               THEN [FireT(T0(notifyArmed), primary, "VALIDATION_OK",
                           [NoCtx EXCEPT !.target =
                              IF marked THEN "Standby" ELSE "Active"])
                       EXCEPT !.xstb[primary] = @ \/ marked]
               ELSE T0(notifyArmed)
     IN IF hold /\ mpReady /\ mp
        THEN \E r \in [Slots -> Fsm!Results], more \in [Slots -> BOOLEAN] :
               Commit(ActivatePending(t0, r, more))
        ELSE Commit(t0)
  /\ hold' = FALSE
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, primary, mpReady, mp,
                 mpCredit, closeCount, closing, reqSched, sched, backupFlagSeen,
                 pendingXqcRemoval, abandonCount, idleSpent, platV, destroyed>>

\* Split by the mark: the bootstrap path is a backup and xquic marks it
\* STANDBY, or the mark fails, or nothing is marked.
BootBackup == BootPrimary /\ IsBackup(primary, TRUE)
EnvTunnelReadyMarked    == BootBackup /\ mp /\ TunnelReady(TRUE)
EnvTunnelReadyMarkFails == BootBackup /\ TunnelReady(FALSE)
EnvTunnelReadyPlain     == ~BootBackup /\ TunnelReady(FALSE)
EnvTunnelReady ==
  EnvTunnelReadyMarked \/ EnvTunnelReadyMarkFails \/ EnvTunnelReadyPlain

EnvEstablish ==
  /\ ~destroyed
  /\ conn = "TunnelReady"
  /\ conn' = "Established"
  /\ UNCHANGED <<perSlot, primary, mpReady, mp, mpCredit, closeCount, closing,
                 reqSched, hold, sched, backupFlagSeen, xqcV, platV,
                 destroyed>>
  /\ IdFrame

ConnClose ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ closeCount < ConnCloseCap
  /\ closeCount' = closeCount + 1
  /\ ConnDown
  /\ UNCHANGED <<slot, opsSet, inc, lastInc, releaseCount, backupFlag,
                 xqcStandby, primary, mpReady, mp, mpCredit, reqSched, hold,
                 sched, backupFlagSeen, abandonCount, platV, destroyed>>
  /\ IdFrame

\* Split by whether a refused abandon found xquic closing first: then this
\* is the close that ends that window (EnvConnCloseClosing).
EnvConnClose        == ~closing /\ ConnClose
EnvConnCloseClosing == closing /\ ConnClose

\* Every slot is reset, then the primary rotates over the reset slots, then
\* cli_start_connection bootstraps the new primary; the start fails when it
\* is not attached, and may fail anyway (xqc_h3_connect).
ResetAll == [i \in Slots |-> Fsm!Step(slot[i], "CONN_RESET", NoCtx).slot]
Rotated  == NextPrimary(ResetAll, primary)

Reconnect ==
  /\ ~destroyed
  /\ conn = "Reconnecting"
  /\ primary' = Rotated
  /\ \/ /\ ResetAll[Rotated].attached
        /\ slot' = [ResetAll EXCEPT ![Rotated] = Bootstrapped(@)]
        /\ conn' = "Connecting"
        /\ xqcSideActive' = [i \in Slots |-> i = Rotated]
        /\ hold' = reqSched
     \/ /\ slot' = ResetAll
        /\ UNCHANGED <<conn, xqcSideActive>>
        /\ hold' = FALSE
  /\ lastInc' = inc
  \* The new connection has only the bootstrap path, AVAILABLE.
  /\ xqcStandby' = [i \in Slots |-> FALSE]
  /\ mpReady' = FALSE
  \* client_reset_paths_for_reconnect clears the wait mask. A new
  \* connection is armed (xqc_conn_try_to_enable_multipath) and has no
  \* usable path id until the peer grants one.
  /\ waitMask' = {}
  /\ maskTouched' = Slots
  /\ waitRefused' = {}
  /\ notifyArmed' = TRUE
  /\ idAvail' = FALSE
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, mp, mpCredit,
                 closeCount, closing, reqSched, sched, backupFlagSeen, xqcV,
                 platV, destroyed>>

EnvReconnectSame    == Rotated = primary /\ Reconnect
EnvReconnectForward == Rotated > primary /\ Reconnect
EnvReconnectWrap    == Rotated < primary /\ Reconnect

ApiDisconnectWhileReconnecting ==
  /\ ~destroyed
  /\ conn = "Reconnecting"
  /\ conn' = "Closed"
  /\ UNCHANGED <<perSlot, primary, mpReady, mp, mpCredit, closeCount, closing,
                 reqSched, hold, sched, backupFlagSeen, xqcV, platV,
                 destroyed>>
  /\ IdFrame

--------------------------------------------------------------------------------
\* Activation, retry, validation, stability

Ticking == conn = "Established" /\ mpReady

ActFrame == UNCHANGED <<opsSet, inc, releaseCount, backupFlag, connV,
                        pendingXqcRemoval, abandonCount, idleSpent, platV,
                        destroyed>>

EnvRetryFire(i) ==
  /\ ~destroyed
  /\ Ticking
  /\ slot[i].state \in {"CreateWait", "Degraded"}
  /\ slot[i].retryArmed
  /\ Activation(i, "retry")
  /\ ActFrame

\* The target is client_path_is_backup(c, p, p->xqc_path_id == 0) at the
\* poll, not at the path's creation; xquic's app status is left alone.
EnvValidationPoll(i) ==
  /\ ~destroyed
  /\ Ticking
  /\ slot[i].state = "Validating"
  /\ xqcSideActive[i]
  /\ Fire(i, "VALIDATION_OK",
          [NoCtx EXCEPT !.target = IF IsBackup(i, slot[i].xqcId = 0)
                                   THEN "Standby" ELSE "Active"])
  /\ UNCHANGED <<opsSet, inc, releaseCount, xqcSideActive, backupFlag,
                 xqcStandby, connV, xqcV, platV, destroyed>>
  /\ IdFrame

\* Split by the target.
EnvValidationPollActive(i) ==
  ~IsBackup(i, slot[i].xqcId = 0) /\ EnvValidationPoll(i)
EnvValidationPollStandby(i) ==
  IsBackup(i, slot[i].xqcId = 0) /\ EnvValidationPoll(i)

EnvStableConfirm(i) ==
  /\ ~destroyed
  /\ Ticking
  /\ slot[i].state \in {"Active", "Standby"}
  /\ slot[i].stableArmed
  /\ slot[i].live
  /\ Fire(i, "STABLE_TICK", [NoCtx EXCEPT !.reached = TRUE])
  /\ UNCHANGED <<opsSet, inc, releaseCount, xqcSideActive, backupFlag,
                 xqcStandby, connV, xqcV, platV, destroyed>>
  /\ IdFrame

ApiManualReactivate(i) ==
  /\ ~destroyed
  /\ Ticking
  /\ ReactEligible(slot[i])
  /\ Activation(i, "manual")
  /\ ActFrame

--------------------------------------------------------------------------------
\* Abstract xquic

XqcFrame == /\ UNCHANGED <<slot, opsSet, inc, lastInc, releaseCount,
                           backupFlag, xqcStandby, connV, nextXqcId, platV,
                           destroyed>>
            /\ IdFrame

\* xquic validates a path on its PATH_RESPONSE (xqc_path_validate), which a
\* closing connection drops unprocessed (xqc_process_frames).
EnvXqcValidate(i) ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ ~closing
  /\ slot[i].live
  /\ ~xqcSideActive[i]
  /\ ~Removing(i)
  /\ xqcSideActive' = [xqcSideActive EXCEPT ![i] = TRUE]
  /\ UNCHANGED <<pendingXqcRemoval, abandonCount, idleSpent>>
  /\ XqcFrame

\* Validation timeout of a path still validating, or the peer's abandon of
\* a path that is not ACTIVE: never an xquic-ACTIVE one.
EnvXqcSpontaneousAbandon(i) ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ mp
  /\ ~xqcSideActive[i]
  /\ slot[i].live
  /\ ~Removing(i)
  /\ abandonCount < AbandonCap
  /\ QueueRemoval(i)
  /\ abandonCount' = abandonCount + 1
  /\ UNCHANGED xqcSideActive
  /\ XqcFrame

\* xquic removes the slot's xquic-ACTIVE path: the peer abandons it, a
\* write error closes it, or its path idle timeout closes it beside another
\* ACTIVE path (an orphan's is PathIdleReap). The first two close the
\* connection instead when it is the only ACTIVE path
\* (xqc_process_path_abandon_frame, xqc_conn_should_close); that case is
\* EnvConnClose.
EnvXqcRemoveActive(i) ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ mp /\ mpReady
  /\ slot[i].live
  /\ xqcSideActive[i]
  /\ OtherActive(i)
  /\ ~Removing(i)
  /\ abandonCount < AbandonCap
  /\ QueueRemoval(i)
  /\ xqcSideActive' = [xqcSideActive EXCEPT ![i] = FALSE]
  /\ abandonCount' = abandonCount + 1
  /\ XqcFrame

\* find_path_by_xqc_id returns the lowest-index live slot with the id. The
\* slot is stamped with the removal's ghost incarnation. Given RemovalsMatch
\* and UniqueLiveIds the only hit is the removal's own slot, so the removal
\* channel is covered structurally by those two invariants;
\* StaleEventHarmless and RemovalRecipient guard later edits of this action.
DeliverRemoval ==
  /\ ~destroyed
  /\ conn \in ConnUp
  /\ \E e \in pendingXqcRemoval :
       LET hits == {i \in Slots : slot[i].live /\ slot[i].xqcId = e[1]} IN
       /\ pendingXqcRemoval' = pendingXqcRemoval \ {e}
       /\ IF hits # {}
          THEN LET i == CHOOSE k \in hits : \A m \in hits : k <= m IN
               /\ slot' = [slot EXCEPT ![i] =
                             Fsm!Step(@, "XQUIC_REMOVED", NoCtx).slot]
               /\ lastInc' = [lastInc EXCEPT ![i] = e[3]]
          ELSE UNCHANGED <<slot, lastInc>>
  /\ UNCHANGED <<opsSet, inc, releaseCount, xqcSideActive, backupFlag,
                 xqcStandby, connV, nextXqcId, abandonCount, idleSpent, platV,
                 destroyed>>
  /\ IdFrame

\* The path idle timeout reaps an orphan, under xquic's close rule
\* (xqc_timer_path_idle_timeout), unless its timer was spent
\* (EnvPathIdleSpend). A quiet standby is kept: the timer is re-armed.
\* Split by outcome: EnvPathIdleReap is the reap of a path that is
\* not a quiet standby, EnvPathIdleReapSiblingFailing that of a STANDBY path
\* whose non-STANDBY sibling has stopped working (PTOs or a socket error),
\* so that xqc_path_is_quiet_standby no longer holds. A path that stops
\* being quiet gets a full idle period first (the wake re-arms its timer,
\* as does the timeout while path_was_quiet_standby is still set); that is
\* time, which the model does not have.
PathIdleReap(i) ==
  /\ ~destroyed
  /\ Orphan(i)
  /\ Closable(i)
  /\ QueueRemoval(i)
  /\ xqcSideActive' = [xqcSideActive EXCEPT ![i] = FALSE]
  /\ UNCHANGED abandonCount
  /\ XqcFrame

EnvPathIdleReap(i) ==
  ~QuietStandby(i) /\ slot[i].xqcId \notin idleSpent /\ PathIdleReap(i)

\* The wake of a path that stops being a quiet standby
\* (xqc_conn_wake_quiet_standby) re-arms its timer, so this reap ignores
\* idleSpent.
EnvPathIdleReapSiblingFailing(i) == QuietStandby(i) /\ PathIdleReap(i)

\* The orphan's path idle timer expires while it is the only xquic-ACTIVE
\* path on a multipath connection: xqc_timer_path_idle_timeout returns
\* early and xqc_timer_expire unsets the timer. It is armed again only by
\* path creation (xqc_send_ctl_create, xqc_path_init), xqc_path_validate, a
\* packet received on the path, xqc_conn_wake_quiet_standby, a Retry
\* (xqc_send_ctl_reset, before any drop) and the timeout itself, which a
\* spent timer never runs. The platform stops reading a dropped slot's
\* socket, so no packet re-arms an orphan's. A live sibling stands for one
\* that received a packet after the orphan's last one, so the connection
\* outlives the orphan's timer. With none, the connection idles out
\* (EnvConnIdleTimeout) at the same instant or earlier: its idle timer has
\* the path's period and restarts only on a received packet, and a wake
\* may have restarted the orphan's after that. Spending only an orphan's
\* timer, and only beside a live sibling, loses no outcome: the mark is
\* read only once another path is xquic-ACTIVE, which within a connection
\* takes EnvXqcValidate of a live sibling, and a spend at any earlier
\* moment can be moved to just before that step. Not fair.
EnvPathIdleSpend(i) ==
  /\ ~destroyed
  /\ Orphan(i)
  /\ mp
  /\ xqcSideActive[i]
  /\ ~OtherActive(i)
  /\ slot[i].xqcId \notin idleSpent
  /\ \E j \in Slots \ {i} : slot[j].live
  /\ idleSpent' = idleSpent \cup {slot[i].xqcId}
  /\ UNCHANGED <<perSlot, connV, pendingXqcRemoval, nextXqcId, abandonCount,
                 platV, destroyed>>
  /\ IdFrame

\* xqc_conn_wake_quiet_standby runs at every send round of an established
\* connection: it records whether each path is a quiet standby
\* (path_was_quiet_standby), and at the first round after a recorded quiet
\* window ends it re-arms the timer of a path still xquic-ACTIVE. While
\* QuietStandby(i) holds nothing reads the mark (EnvPathIdleReap needs
\* ~QuietStandby, EnvPathIdleSpend the only xquic-ACTIVE path,
\* EnvPathIdleReapSiblingFailing ignores it), so the model clears it
\* during the window instead. Fair: rounds keep coming (the keep-alive
\* PING keeps the engine running), and the fairness forces the step only
\* in a window that never ends, where nothing reads the mark. Two gaps
\* remain, both of time, which the model does not have. Each needs the
\* working sibling to leave while another STANDBY sibling stays
\* xquic-ACTIVE, so three slots and a backup scheduler, the first also a
\* close:
\*   - The wake does not run once xquic is closing, hence ~closing. A mark
\*     cleared before closing stands for a window that ends before it;
\*     one that ends while closing gets no re-arm, yet EnvPathIdleReap may
\*     then reap the orphan before ConnDown (kinder; after ConnDown the
\*     path is gone either way).
\*   - The step may be skipped through a window of any length; if the
\*     window then ends while the orphan is Closable, the mark blocks
\*     EnvPathIdleReap for good, where xquic re-arms at the next round and
\*     reaps (stricter). Clearing the mark when a window starts instead
\*     would lose a window that ends before the next round (kinder).
EnvQuietRearm(i) ==
  /\ ~destroyed
  /\ ~closing
  /\ Orphan(i)
  /\ QuietStandby(i)
  /\ slot[i].xqcId \in idleSpent
  /\ idleSpent' = idleSpent \ {slot[i].xqcId}
  /\ UNCHANGED <<perSlot, connV, pendingXqcRemoval, nextXqcId, abandonCount,
                 platV, destroyed>>
  /\ IdFrame

\* Otherwise the connection idles out. A quiet standby is Closable (its
\* working sibling is xquic-ACTIVE), so it never idles the connection out.
EnvConnIdleTimeout ==
  /\ ~destroyed
  /\ \E i \in Slots : Orphan(i) /\ ~Closable(i)
  /\ ConnDown
  /\ UNCHANGED <<slot, opsSet, inc, lastInc, releaseCount, backupFlag,
                 xqcStandby, primary, mpReady, mp, mpCredit, closeCount,
                 reqSched, hold, sched, backupFlagSeen, abandonCount,
                 platV, destroyed>>
  /\ IdFrame

--------------------------------------------------------------------------------
\* Platform and API (current handles only, as in MqvpnPathSlot)

\* mqvpn_client_add_path takes the first CLOSED_FREE slot, else appends;
\* with unused slots FreshSlot at the top, both are the lowest CLOSED_FREE.
FirstFree(i) ==
  /\ slot[i].state = "ClosedFree"
  /\ \A j \in Slots : j < i => slot[j].state # "ClosedFree"

\* The slot's wait bit is cleared, and with multipath ready, a connection
\* and no hold the pending slots are activated in the same call. The path's
\* flag, and backup_flag_seen with it, are set before that pass.
AddAt(i) ==
  /\ inc[i] < MaxIncarnations
  /\ \E flag \in AddFlags :
       LET seen == backupFlagSeen \/ flag
           t0 == [T0(notifyArmed) EXCEPT
                    !.slot[i] = Fsm!Step(FreshSlot, "ADD", NoCtx).slot,
                    !.inc[i] = inc[i] + 1,
                    !.lastInc[i] = inc[i] + 1,
                    !.bflag[i] = flag,
                    !.bseen = seen,
                    !.mask = @ \ {i},
                    !.touched = {i}]
       IN /\ backupFlag' = [backupFlag EXCEPT ![i] = flag]
          /\ backupFlagSeen' = seen
          /\ IF mpReady /\ mp /\ conn \in ConnUp /\ ~hold
             THEN \E r \in [Slots -> Fsm!Results],
                     more \in [Slots -> BOOLEAN] :
                    Commit(ActivatePending(t0, r, more))
             ELSE Commit(t0)
  /\ opsSet' = [opsSet EXCEPT ![i] = TRUE]
  /\ inc' = [inc EXCEPT ![i] = @ + 1]
  /\ UNCHANGED <<releaseCount, primary, conn, mpReady, mp, mpCredit,
                 closeCount, closing, reqSched, hold, sched, pendingXqcRemoval,
                 abandonCount, idleSpent, platV, destroyed>>

ApiAddFresh ==
  /\ ~destroyed
  /\ \E i \in Slots : FirstFree(i) /\ inc[i] = 0 /\ AddAt(i)

\* Adds so far into a slot that was used before, over all slots.
RECURSIVE ReusesFrom(_)
ReusesFrom(k) ==
  IF k > NSlots THEN 0
  ELSE (IF inc[k] > 1 THEN inc[k] - 1 ELSE 0) + ReusesFrom(k + 1)

ApiAddReuse ==
  /\ ~destroyed
  /\ ReusesFrom(1) < MaxReuses
  /\ \E i \in Slots : FirstFree(i) /\ inc[i] >= 1 /\ AddAt(i)

\* The abandon (xqc_conn_close_path) goes out only for a live path on a
\* connection; the caller ignores a failure. xqc_conn_close_path checks
\* first whether xquic is already closing the connection (-XQC_CLOSING,
\* ending with cb_h3_conn_close), then multipath support
\* (-XQC_EMP_NOT_SUPPORT_MP), then, for a live path with no removal
\* pending, which xquic still has, the only xquic-ACTIVE path
\* (-XQC_EMP_NO_ACTIVE_PATH). Otherwise xqc_path_immediate_close succeeds.
\* The model lets the closing refusal happen only where the abandon would
\* otherwise succeed (due): the refusal sets closing, and that close is
\* EnvConnCloseClosing, so the refusal needs a close left under
\* ConnCloseCap. Once closing, every abandon fails. A drop that xquic would
\* refuse anyway (a path that is not Closable, or one whose removal is
\* pending) never sets closing, although in C it too is refused with
\* -XQC_CLOSING while xquic is closing: the closing windows that only such
\* a drop finds are not explored (see Not modelled in the header).
DropLike(i, ev) ==
  /\ ~destroyed
  /\ slot[i].state # "ClosedFree"
  /\ LET due == /\ slot[i].live /\ conn \in ConnUp /\ ~Removing(i)
                /\ Closable(i) /\ ~closing
     IN \E abandonOk \in (IF ~due THEN {FALSE}
                          ELSE IF closeCount < ConnCloseCap THEN BOOLEAN
                          ELSE {TRUE}) :
          IF abandonOk
          THEN /\ QueueRemoval(i)
               /\ xqcSideActive' = [xqcSideActive EXCEPT ![i] = FALSE]
               /\ UNCHANGED closing
          ELSE /\ UNCHANGED <<pendingXqcRemoval, idleSpent, xqcSideActive>>
               /\ closing' = (closing \/ due)
  /\ Fire(i, ev, NoCtx)
  /\ releaseObligations' = IF opsSet[i] /\ ~slot[i].released
                           THEN releaseObligations \cup {<<i, inc[i]>>}
                           ELSE releaseObligations
  /\ UNCHANGED <<opsSet, inc, releaseCount, backupFlag, xqcStandby, primary,
                 conn, mpReady, mp, mpCredit, closeCount, reqSched, hold, sched,
                 backupFlagSeen, nextXqcId, abandonCount, pendingRelease,
                 dupCount, destroyed>>
  /\ IdFrame

ApiDrop(i)   == DropLike(i, "PLATFORM_DROP")
ApiRemove(i) == DropLike(i, "REMOVE_API")

PlatformRelease ==
  /\ ~destroyed
  /\ \E h \in releaseObligations :
       /\ releaseObligations' = releaseObligations \ {h}
       /\ pendingRelease' = pendingRelease \cup {h}
  /\ UNCHANGED <<perSlot, connV, xqcV, dupCount, destroyed>>
  /\ IdFrame

PlatformDupRelease ==
  /\ ~destroyed
  /\ dupCount < DupReleaseCap
  /\ \E i \in Slots : \E k \in 1..inc[i] :
       /\ pendingRelease' = pendingRelease \cup {<<i, k>>}
       /\ dupCount' = dupCount + 1
  /\ UNCHANGED <<perSlot, connV, xqcV, releaseObligations, destroyed>>
  /\ IdFrame

\* find_path_by_handle finds no slot for an earlier incarnation's handle;
\* the guards of the current one are MqvpnPathSlot's.
DeliverReleaseCurrent ==
  /\ ~destroyed
  /\ \E h \in pendingRelease :
       LET i == h[1] IN
       /\ h[2] = inc[i]
       /\ pendingRelease' = pendingRelease \ {h}
       /\ IF /\ slot[i].state = "ClosedDropped"
             /\ ~slot[i].released
             /\ opsSet[i]
          THEN /\ opsSet' = [opsSet EXCEPT ![i] = FALSE]
               /\ releaseCount' = [releaseCount EXCEPT ![i][h[2]] = @ + 1]
               /\ slot' = [slot EXCEPT ![i] =
                             Fsm!Step(@, "TRANSPORT_RELEASED", NoCtx).slot]
               /\ lastInc' = [lastInc EXCEPT ![i] = h[2]]
          ELSE UNCHANGED <<opsSet, releaseCount, slot, lastInc>>
  /\ UNCHANGED <<inc, xqcSideActive, backupFlag, xqcStandby, connV, xqcV,
                 releaseObligations, dupCount, destroyed>>
  /\ IdFrame

DeliverReleaseStale ==
  /\ ~destroyed
  /\ \E h \in pendingRelease :
       /\ h[2] < inc[h[1]]
       /\ pendingRelease' = pendingRelease \ {h}
  /\ UNCHANGED <<perSlot, connV, xqcV, releaseObligations, dupCount,
                 destroyed>>
  /\ IdFrame

EnvDestroy ==
  /\ ~destroyed
  /\ destroyed' = TRUE
  /\ releaseCount' = [i \in Slots |->
                        IF ~slot[i].released /\ opsSet[i]
                        THEN [releaseCount[i] EXCEPT ![inc[i]] = @ + 1]
                        ELSE releaseCount[i]]
  /\ opsSet' = [i \in Slots |->
                  IF ~slot[i].released /\ opsSet[i] THEN FALSE ELSE opsSet[i]]
  /\ UNCHANGED <<slot, inc, lastInc, xqcSideActive, backupFlag, xqcStandby,
                 connV, xqcV, platV>>
  /\ IdFrame

--------------------------------------------------------------------------------

Init ==
  /\ slot = [i \in Slots |-> FreshSlot]
  /\ opsSet = [i \in Slots |-> FALSE]
  /\ inc = [i \in Slots |-> 0]
  /\ lastInc = [i \in Slots |-> 0]
  /\ releaseCount = [i \in Slots |-> [k \in 1..MaxIncarnations |-> 0]]
  /\ xqcSideActive = [i \in Slots |-> FALSE]
  /\ backupFlag = [i \in Slots |-> FALSE]
  /\ xqcStandby = [i \in Slots |-> FALSE]
  /\ primary = 1
  /\ sched \in Scheds
  /\ backupFlagSeen = FALSE
  /\ conn = "Idle"
  /\ mpReady = FALSE
  /\ mp \in BOOLEAN
  /\ mpCredit \in BOOLEAN
  /\ closeCount = 0
  /\ closing = FALSE
  /\ pendingXqcRemoval = {}
  /\ nextXqcId = 1
  /\ abandonCount = 0
  /\ idleSpent = {}
  /\ releaseObligations = {}
  /\ pendingRelease = {}
  /\ dupCount = 0
  /\ reqSched \in BOOLEAN
  /\ hold = FALSE
  /\ destroyed = FALSE
  /\ idAvail = FALSE
  /\ notifyArmed = TRUE
  /\ waitMask = {}
  /\ maskTouched = {}
  /\ waitRefused = {}

\* A plain disjunction of the named actions, so that each coverage line is
\* an action (ApiDrop and ApiRemove both as DropLike); formal/run_tlc.sh
\* fails when one never takes a step, unless the configuration names it as
\* unreachable under its bounds.
Next ==
  \/ ApiConnect \/ EnvIdGrant \/ EnvIdRevoke \/ EnvIdReady \/ EnvIdWatchdog
  \/ EnvTunnelReadyMarked \/ EnvTunnelReadyMarkFails \/ EnvTunnelReadyPlain
  \/ EnvEstablish
  \/ EnvConnClose \/ EnvConnCloseClosing
  \/ EnvReconnectSame \/ EnvReconnectForward \/ EnvReconnectWrap
  \/ ApiDisconnectWhileReconnecting
  \/ DeliverRemoval \/ EnvConnIdleTimeout
  \/ ApiAddFresh \/ ApiAddReuse
  \/ PlatformRelease \/ PlatformDupRelease
  \/ DeliverReleaseCurrent \/ DeliverReleaseStale
  \/ EnvDestroy
  \/ \E i \in Slots :
       \/ EnvRetryFire(i)
       \/ EnvValidationPollActive(i) \/ EnvValidationPollStandby(i)
       \/ EnvStableConfirm(i) \/ ApiManualReactivate(i)
       \/ EnvXqcValidate(i) \/ EnvXqcSpontaneousAbandon(i)
       \/ EnvXqcRemoveActive(i) \/ EnvPathIdleReap(i)
       \/ EnvPathIdleReapSiblingFailing(i)
       \/ EnvPathIdleSpend(i) \/ EnvQuietRearm(i)
       \/ ApiDrop(i) \/ ApiRemove(i)

Spec == Init /\ [][Next]_vars

\* Fairness: the one-slot model's environment assumptions, carried over to
\* the table, plus path ids and validation. Weakly fair are: xquic's
\* delivery of a removal (DeliverRemoval) and of the tunnel response
\* (EnvTunnelReady); the platform's obligations, which are to release a
\* dropped slot's transport and report it (PlatformRelease, then
\* DeliverReleaseCurrent \/ DeliverReleaseStale as one action, the
\* one-slot model's DeliverRelease) and to report the tunnel up
\* (EnvEstablish, mqvpn_client_set_tun_active); reconnect attempts
\* (Reconnect); the connection's idle timeout (EnvConnIdleTimeout); the
\* close that ends a closing window (EnvConnCloseClosing); and per slot
\* the armed retry timer (EnvRetryFire), the validation poll of the tick
\* (EnvValidationPoll), the reap of an orphan that is not a quiet standby
\* and whose timer is not spent (EnvPathIdleReap) and the re-arming of a
\* quiet standby's spent timer (EnvQuietRearm). Every other action may or
\* may not happen, among them xquic's own validation (EnvXqcValidate: an
\* unreachable path is never validated), the peer's revoke (EnvIdRevoke),
\* the spending of an orphan's idle timer (EnvPathIdleSpend), the reap of
\* a quiet standby whose sibling fails (EnvPathIdleReapSiblingFailing),
\* the path ID watchdog's retry (EnvIdWatchdog, whose comment says why),
\* and the operator's calls (connect, add, drop, remove, manual
\* reactivation, disconnect).
\*
\* Environment assumptions on path ids: the peer keeps granting them
\* (WF EnvIdGrant), and usable ids are not taken away forever. The peer
\* may retire an id again before xquic next checks for one
\* (xqc_engine_process_conn), and the client's own path creations (an
\* add, a manual reactivation, a retry) may take it first, so EnvIdReady
\* can be enabled and disabled forever and weak fairness would not
\* deliver it; strong fairness says that a usable id offered again and
\* again while the notification is armed is eventually seen. This is an
\* assumption about the environment: xquic meets it on its ordinary
\* receive path, where the ready check runs in the same engine pass as the
\* packet that makes a path id usable; formal/README.md names the
\* exceptions. The mqvpn server's grants are bounded (it raises the
\* path-id limit to 255 at most), far above the ids used here. A server
\* that stops granting does not leave the client waiting for good: once a
\* refusal comes PATH_ID_GRANT_TIMEOUT_US or more after the first (the
\* watchdog's own retry, or a later retry-timer or manual attempt),
\* tick_path_id_watchdog runs xqc_engine_main_logic, so that a
\* notification already due cancels the close, and then closes the
\* connection, when reconnect is on, so that the paths join a new one.
\* That close is an EnvConnClose, which is not fair, so the
\* liveness results do not rest on it: they assume the grants (WF
\* EnvIdGrant). The notification is never delivered unarmed: EnvIdReady
\* requires notifyArmed.
Fairness ==
  /\ WF_vars(DeliverRemoval)
  /\ WF_vars(PlatformRelease)
  /\ WF_vars(DeliverReleaseCurrent \/ DeliverReleaseStale)
  /\ WF_vars(EnvTunnelReady)
  /\ WF_vars(EnvEstablish)
  /\ WF_vars(Reconnect)
  /\ WF_vars(EnvConnIdleTimeout)
  /\ WF_vars(EnvConnCloseClosing)
  /\ WF_vars(EnvIdGrant)
  /\ SF_vars(EnvIdReady)
  /\ \A i \in Slots :
       /\ WF_vars(EnvRetryFire(i))
       /\ WF_vars(EnvValidationPoll(i))
       /\ WF_vars(EnvPathIdleReap(i))
       /\ WF_vars(EnvQuietRearm(i))

LiveSpec == Spec /\ Fairness

--------------------------------------------------------------------------------
\* Properties: MqvpnPathSlot's per-slot ones, quantified over the slots,
\* then the table's own.

TypeOK ==
  /\ slot \in [Slots -> [state : Fsm!States, attached : BOOLEAN,
                         live : BOOLEAN, released : BOOLEAN, xqcId : XqcIds,
                         retries : 0..MaxRetries, retryArmed : BOOLEAN,
                         stableArmed : BOOLEAN]]
  /\ opsSet \in [Slots -> BOOLEAN]
  /\ inc \in [Slots -> Incs]
  /\ lastInc \in [Slots -> Incs]
  /\ releaseCount \in [Slots -> [1..MaxIncarnations -> 0..2]]
  /\ xqcSideActive \in [Slots -> BOOLEAN]
  /\ backupFlag \in [Slots -> BOOLEAN]
  /\ xqcStandby \in [Slots -> BOOLEAN]
  /\ primary \in Slots
  /\ sched \in SchedKinds
  /\ backupFlagSeen \in BOOLEAN
  /\ conn \in ConnStates
  /\ mpReady \in BOOLEAN
  /\ mp \in BOOLEAN
  /\ mpCredit \in BOOLEAN
  /\ closeCount \in 0..ConnCloseCap
  /\ closing \in BOOLEAN
  /\ pendingXqcRemoval \subseteq (XqcIds \X Slots \X (1..MaxIncarnations))
  /\ nextXqcId \in 1..MaxXqcIds
  /\ abandonCount \in 0..AbandonCap
  /\ idleSpent \subseteq XqcIds
  /\ releaseObligations \subseteq (Slots \X (1..MaxIncarnations))
  /\ pendingRelease \subseteq (Slots \X (1..MaxIncarnations))
  /\ dupCount \in 0..DupReleaseCap
  /\ reqSched \in BOOLEAN
  /\ hold \in BOOLEAN
  /\ destroyed \in BOOLEAN
  /\ idAvail \in BOOLEAN
  /\ notifyArmed \in BOOLEAN
  /\ waitMask \subseteq Slots
  /\ maskTouched \subseteq Slots
  /\ waitRefused \subseteq Slots

HoldNotAfterTunnelReady ==
  hold => conn \in {"Connecting", "Reconnecting", "Closed"}

InvPerState == \A i \in Slots : Fsm!Legal(slot[i])

OpsConsistent == ~destroyed => \A i \in Slots : opsSet[i] <=> ~slot[i].released

ReleaseAtMostOnce ==
  \A i \in Slots : \A k \in 1..MaxIncarnations : releaseCount[i][k] <= 1

EarlierIncarnationsReleased ==
  \A i \in Slots : \A k \in 1..MaxIncarnations :
    k < inc[i] => releaseCount[i][k] = 1

ReleasedMeansFinalized ==
  ~destroyed =>
    \A i \in Slots :
      slot[i].released <=> (inc[i] = 0 \/ releaseCount[i][inc[i]] = 1)

NoLeakAtDestroy ==
  destroyed =>
    \A i \in Slots : \A k \in 1..MaxIncarnations :
      k <= inc[i] => releaseCount[i][k] = 1

StaleEventHarmless ==
  [][ \A i \in Slots : slot'[i] # slot[i] => lastInc'[i] = inc'[i] ]_vars

FreeQuiescent ==
  [][ \A i \in Slots :
        (slot[i].state = "ClosedFree" /\ slot'[i].state # "ClosedFree")
          => inc'[i] = inc[i] + 1 ]_vars

\* find_path_by_xqc_id is unambiguous.
UniqueLiveIds ==
  \A i, j \in Slots :
    (i # j /\ slot[i].live /\ slot[j].live) => slot[i].xqcId # slot[j].xqcId

\* A pending removal names the live path of the slot and incarnation that
\* raised it (MqvpnPathSlot's RemovalsBelongToCurrentIncarnation, per slot).
RemovalsMatch ==
  \A e \in pendingXqcRemoval :
    /\ slot[e[2]].live
    /\ slot[e[2]].xqcId = e[1]
    /\ inc[e[2]] = e[3]

XqcActiveIsLive == \A i \in Slots : xqcSideActive[i] => slot[i].live

\* xquic closes the connection with its last ACTIVE path (xqc_conn_should_close).
UpHasXqcActive == conn \in ConnUp => \E i \in Slots : xqcSideActive[i]

\* The id-keyed delivery changes only the slot, and the incarnation, that
\* raised the removal. It follows from RemovalsMatch and UniqueLiveIds (see
\* DeliverRemoval), so it cannot fail first; it guards later edits.
RemovalRecipient ==
  [][ DeliverRemoval =>
        \A e \in pendingXqcRemoval \ pendingXqcRemoval' :
          \A i \in Slots :
            slot'[i] # slot[i] => (e[2] = i /\ e[3] = inc[i]) ]_vars

\* The client's ACTIVE / STANDBY agrees with the app status xquic records.
StandbyAgrees ==
  \A i \in Slots :
    slot[i].state \in {"Active", "Standby"} =>
      (slot[i].state = "Standby" <=> xqcStandby[i])

\* A wait bit changes only in a step entitled to change it, and enters only
\* with a manual reactivation refused for want of a path id. The ghosts are
\* written where the attempt, reset, reuse or skip is modelled, not where
\* the mask is: lastInc keeps its value between events, and a refused
\* manual reactivation leaves the slot unchanged.
WaitMaskJustified ==
  [][ \A i \in Slots :
        /\ (i \in waitMask) # (i \in waitMask') => i \in maskTouched'
        /\ (i \notin waitMask /\ i \in waitMask') => i \in waitRefused' ]_vars

\* Liveness (LiveSpec). A dropped slot is eventually free, and a slot in a
\* retry state escapes it, unless the client is destroyed or its connection
\* closed for good (MqvpnPathSlot's, per slot). DroppedLeadsToFree fails in
\* every liveness configuration of the table and is listed in none (see
\* their comments); it is kept here to be listed again once the client
\* reaps such a slot.
DroppedLeadsToFree ==
  \A i \in Slots :
    (slot[i].state = "ClosedDropped")
      ~> (slot[i].state = "ClosedFree" \/ destroyed \/ conn = "Closed")

RetryEscapes ==
  \A i \in Slots :
    (slot[i].state \in {"CreateWait", "Degraded"})
      ~> (slot[i].state \in {"Validating", "ClosedRecoverable",
                             "ClosedDropped", "Pending"}
          \/ destroyed \/ conn = "Closed")

\* A waiting slot is eventually tried or loses its bit, unless the
\* connection goes down (the reset clears the mask) or the client is
\* destroyed; assuming that the operator calls manual reactivation only
\* finitely often. The assumption is part of this property only. Without
\* it the property fails on three slots. The part of TLC's counterexample
\* that xquic's ordering allows is a cycle: between two grants the operator
\* reactivates an earlier slot, which is refused for want of a path id and
\* joins the wait mask; the next notification's waiting pass tries that
\* slot first, its creation fails PERMANENT after using up the path id, and
\* the later waiting slot is refused again. It is a witness in the model,
\* not a realistic outage: starving the slot for good needs xqc_path_init
\* to fail on every round and more grants than the server gives.
WaitingEventuallyTried ==
  (<>[][\A j \in Slots : ~ApiManualReactivate(j)]_vars)
    => \A i \in Slots :
         (i \in waitMask)
           ~> (i \notin waitMask \/ conn \in {"Reconnecting", "Closed"}
               \/ destroyed)

\* A path xquic has validated is confirmed ACTIVE or STANDBY (by the tick's
\* validation poll, or by the tunnel response for the path the connection
\* starts on), unless it leaves VALIDATING otherwise (reset, drop, removal)
\* or stops being xquic-ACTIVE. EnvDestroy leaves slot and xqcSideActive
\* as they are, hence the destroyed escape.
ValidatedEventuallyConfirmed ==
  \A i \in Slots :
    (slot[i].state = "Validating" /\ xqcSideActive[i])
      ~> (slot[i].state # "Validating" \/ ~xqcSideActive[i] \/ destroyed)

\* A PENDING slot on an established multipath connection with no hold is
\* eventually tried with a path id: a refused attempt leaves it PENDING.
PendingEventuallyTried ==
  \A i \in Slots :
    (slot[i].state = "Pending" /\ conn = "Established" /\ mpReady /\ ~hold)
      ~> (slot[i].state # "Pending" \/ conn # "Established" \/ destroyed)

================================================================================
