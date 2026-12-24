// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * reorder_rx.c — receiver side of the reorder shim: the
 * seq-indexed ring, the flow table, dispatch, gap timeout and eviction.
 *
 * Shares only reorder.h with the TX side. The ring is file-local; unit tests
 * reach it by #include-ing this .c.
 */

#include "reorder_rx.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

/* ───────────────────────────── elastic ring ───────────────────────────────
 *
 * Buffered seqs always lie in [expected, expected + cap), so a seq-indexed ring
 * gives O(1) contains/insert/remove. It grows by span, not count: when
 * (seq - expected) >= size it doubles and rehashes, up to cap. slots is
 * allocated on the first out-of-order insert; until then the ring is empty.
 */

struct slot {
    uint64_t seq;        /* sequence number occupying this slot */
    uint16_t len;        /* inner packet length */
    void *pkt;           /* shared-pool packet reference (caller-owned) */
    uint64_t enqueue_us; /* admit time; residence = deliver_us - enqueue_us */
};

/* Added-latency bucket upper bounds (µs); see MQVPN_REORDER_LAT_BUCKETS. */
static const uint64_t reorder_lat_bound_us[MQVPN_REORDER_LAT_BUCKETS] = {
    0, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, UINT64_MAX};
_Static_assert(sizeof(reorder_lat_bound_us) / sizeof(reorder_lat_bound_us[0]) ==
                   MQVPN_REORDER_LAT_BUCKETS,
               "lat bound table size must match bucket count");

struct ring {
    struct slot *slots; /* `size` entries, lazily allocated */
    uint32_t size;      /* power of two; grows to cover span, up to cap */
    uint32_t cap;       /* upper bound (power of two); window = [expected, +cap) */
    uint32_t count;     /* occupied slots */
    uint64_t bytes;     /* sum of buffered packet lengths */
    /* Optional running total of slot-array bytes (the rx's ring_bytes_used,
     * charged against the shared pool, §13.2). NULL = not accounted. */
    uint64_t *mem_acct;
};

#define RING_IDX(r, s) ((uint32_t)((s) & ((uint64_t)((r)->size) - 1)))

/* Slot-array bytes of a ring of `n` slots: what a peer-chosen seq span costs. */
#define RING_SLOT_BYTES(n) ((uint64_t)(n) * sizeof(struct slot))

/* First allocation size: small spans (the common case) are covered without a
 * chain of 1→2→4→8 regrowths each time a drained ring is re-allocated. */
#define RING_MIN_SIZE 16u

/* Initialize a ring from config cap (§13.2): cap pinned, slots lazy. cap is
 * assumed a non-zero power of two (validated by mqvpn_reorder_config_validate). */
static void
ring_init(struct ring *r, uint32_t cap)
{
    r->slots = NULL;
    r->size = 0;
    r->cap = cap;
    r->count = 0;
    r->bytes = 0;
    r->mem_acct = NULL;
}

/* Release the slots array (does NOT free the referenced packets — those are
 * caller/pool owned). After free the ring is empty and slots==NULL; cap and
 * mem_acct are kept, and the array's bytes are uncharged. */
static void
ring_free(struct ring *r)
{
    if (r->mem_acct != NULL && r->slots != NULL) {
        uint64_t b = RING_SLOT_BYTES(r->size);
        *r->mem_acct = *r->mem_acct >= b ? *r->mem_acct - b : 0; /* never underflow */
    }
    free(r->slots);
    r->slots = NULL;
    r->size = 0;
    r->count = 0;
    r->bytes = 0;
}

static int
ring_empty(const struct ring *r)
{
    return r->count == 0;
}

/* Seq is beyond the window [expected, expected + cap) and needs
 * slide_window_to. Valid before slots are allocated; ahead packets only. */
static int
ring_far_ahead(const struct ring *r, uint64_t seq, uint64_t expected)
{
    return (seq - expected) >= r->cap;
}

static int
ring_contains(const struct ring *r, uint64_t seq)
{
    if (r->slots == NULL) {
        return 0;
    }
    const struct slot *s = &r->slots[RING_IDX(r, seq)];
    return s->pkt != NULL && s->seq == seq;
}

static int
ring_alloc_slots(struct ring *r, uint32_t new_size)
{
    struct slot *ns = (struct slot *)calloc(new_size, sizeof(struct slot));
    if (ns == NULL) {
        return -1;
    }
    r->slots = ns;
    r->size = new_size;
    return 0;
}

/* Size the ring must have to cover `span`: the smallest power of two strictly
 * greater than span, starting from the current size (never shrinks while
 * allocated) or RING_MIN_SIZE, and never above cap. */
static uint32_t
ring_size_for_span(const struct ring *r, uint64_t span)
{
    uint32_t want = r->size ? r->size : (RING_MIN_SIZE < r->cap ? RING_MIN_SIZE : r->cap);
    while (want <= span && want < r->cap) {
        want <<= 1;
    }
    return want;
}

/* Extra slot-array bytes an insert at `span` would allocate (0 if it fits).
 * The admit path charges this against the shared pool before inserting. */
static uint64_t
ring_growth_bytes(const struct ring *r, uint64_t span)
{
    if (r->slots != NULL && span < r->size) {
        return 0;
    }
    uint32_t cur = r->slots != NULL ? r->size : 0;
    return RING_SLOT_BYTES(ring_size_for_span(r, span)) - RING_SLOT_BYTES(cur);
}

/* Grow the ring so size > span (i.e. (seq-expected) < size), doubling and
 * rehashing, capped at cap. Returns 0 on success, -1 on OOM. The caller has
 * already ensured the seq is in-window (span < cap), so a fitting size <= cap
 * always exists. */
static int
ring_grow_to_cover(struct ring *r, uint64_t span)
{
    uint32_t want = ring_size_for_span(r, span);
    if (want == r->size && r->slots != NULL) {
        return 0; /* already big enough */
    }

    struct slot *old = r->slots;
    uint32_t old_size = r->size;
    if (ring_alloc_slots(r, want) != 0) {
        r->slots = old;
        r->size = old_size;
        return -1;
    }
    if (old != NULL) {
        for (uint32_t i = 0; i < old_size; i++) {
            if (old[i].pkt != NULL) {
                r->slots[RING_IDX(r, old[i].seq)] = old[i];
            }
        }
        free(old);
    }
    if (r->mem_acct != NULL) {
        *r->mem_acct +=
            RING_SLOT_BYTES(want) - RING_SLOT_BYTES(old != NULL ? old_size : 0);
    }
    return 0;
}

/* Caller guarantees seq is in the window and not a duplicate. Returns
 * -1 on OOM. */
static int
ring_insert(struct ring *r, uint64_t seq, void *pkt, uint16_t len, uint64_t expected,
            uint64_t enqueue_us)
{
    uint64_t span = seq - expected;
    if (r->slots == NULL || span >= r->size) {
        if (ring_grow_to_cover(r, span) != 0) {
            return -1;
        }
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    s->seq = seq;
    s->len = len;
    s->pkt = pkt;
    s->enqueue_us = enqueue_us;
    r->count++;
    r->bytes += len;
    return 0;
}

/* Remove seq and return its packet, or NULL if absent. */
static void *
ring_remove(struct ring *r, uint64_t seq, uint16_t *out_len, uint64_t *out_enqueue_us)
{
    if (r->slots == NULL) {
        return NULL;
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    if (s->pkt == NULL || s->seq != seq) {
        return NULL;
    }
    void *pkt = s->pkt;
    if (out_len != NULL) {
        *out_len = s->len;
    }
    if (out_enqueue_us != NULL) {
        *out_enqueue_us = s->enqueue_us;
    }
    s->pkt = NULL;
    s->seq = 0;
    r->count--;
    r->bytes -= s->len;
    s->len = 0;
    s->enqueue_us = 0;
    if (r->count == 0) {
        /* Drained: give the slot array back. Its size follows the peer-chosen
         * seq span, so an idle flow must not keep it (§13.2: idle flows hold
         * no ring memory; the next out-of-order insert re-allocates lazily). */
        ring_free(r);
    }
    return pkt;
}

/* Lowest buffered seq; the window bounds the scan by size. The ring
 * must be non-empty. */
static uint64_t
ring_lowest_seq(const struct ring *r, uint64_t expected)
{
    if (r->slots == NULL) {
        return expected; /* never grown: empty */
    }
    for (uint32_t i = 0; i < r->size; i++) {
        uint64_t seq = expected + i;
        const struct slot *s = &r->slots[RING_IDX(r, seq)];
        if (s->pkt != NULL && s->seq == seq) {
            return seq;
        }
    }
    return expected; /* empty ring: callers never get here */
}

/* ─────────────────────── reorder_flow + stats ─────────────────────────────
 *
 * Per-flow receiver state. A buffered packet is a heap copy (the caller reuses
 * its datagram buffer) owned by the ring until delivered or discarded, and
 * charged to the shared byte budget (pool_bytes_used).
 */

typedef struct mqvpn_reorder_flow {
    mqvpn_flow_key_t key;
    uint64_t expected;
    int initialized;
    struct ring buffer; /* elastic ring */

    int gap_timer_active;
    uint64_t gap_deadline_us;
    uint64_t gap_armed_us;
    uint32_t wait_ms; /* receiver-local; v1 = max_wait_ms */
    /* Reordering mark (3GPP TS 38.323 RX_NEXT / RX_REORD).
     * rx_next: highest buffered seq + 1 in this epoch, set only on a successful
     * ring_insert so reord-1 is always buffered; cleared by FLOW_RESET.
     * reord: the armed period's mark; the timeout skips every gap below it.
     * Valid only while gap_timer_active. */
    uint64_t rx_next;
    uint64_t reord;

    uint64_t last_seen_us;     /* observation time (stats) */
    uint64_t last_progress_us; /* deliver/buffer/advance time (eviction) */

    /* ACK-direction demotion. pass_through: demoted, delivered without
     * reordering (ring freed). classify_*: counts over the first
     * classify_window real-traffic packets. */
    int pass_through;
    uint16_t classify_seen;
    uint16_t classify_large;

    mqvpn_reorder_stats_t stats;
    struct mqvpn_reorder_flow *next; /* hash chain */
    /* §13.5 recency list, ordered by last_progress_us (head = least recent):
     * O(1) at-cap LRU eviction, and the walk order of tick and get_stats. */
    struct mqvpn_reorder_flow *lru_prev;
    struct mqvpn_reorder_flow *lru_next;
} mqvpn_reorder_flow_t;

/* Process result. */
typedef enum {
    REORDER_DELIVERED,     /* in-order / cold-start: delivered immediately */
    REORDER_BUFFERED,      /* ahead: buffered */
    REORDER_DROPPED_LATE,  /* seq < expected */
    REORDER_DROPPED_LIMIT, /* per-flow limit / pool exhaustion / duplicate */
} reorder_process_result;

struct mqvpn_reorder_rx {
    mqvpn_reorder_config_t cfg;
    uint64_t hash_seed;
    mqvpn_reorder_deliver_fn deliver;
    void *deliver_ctx;

    mqvpn_reorder_flow_t **buckets;
    uint32_t n_buckets;   /* power of two; doubles with n_flows up to max_buckets */
    uint32_t max_buckets; /* sized from cfg.max_flows like the TX table */
    uint32_t n_flows;
    mqvpn_reorder_flow_t *lru_head; /* least recent last_progress_us */
    mqvpn_reorder_flow_t *lru_tail; /* most recent */

    /* Lower bound that, with next_deadline_us below, lets
     * mqvpn_reorder_rx_tick skip its pass over every flow: no flow can become
     * idle before next_idle_us. Creating a flow lowers it, each pass
     * recomputes it exactly, and progress only moves the real value later, so
     * the pass still runs on the first tick that has something to do. (A
     * clock that steps back could only delay an eviction by that step.) */
    uint64_t next_idle_us;

    /* Byte budget shared by all flows' buffered copies, capped at
     * cfg.global_max_buffer_bytes. */
    uint64_t pool_bytes_used;
    /* Slot-array bytes of every flow's ring. Charged against the same
     * global_max_buffer_bytes budget as pool_bytes_used: the array size follows
     * the peer-chosen seq span, not the bytes buffered, so it needs its own
     * counter but no separate allowance. */
    uint64_t ring_bytes_used;

    /* Lower bound on the earliest armed gap deadline (UINT64_MAX = none).
     * Lowered whenever a timer is armed, recomputed exactly by every tick that
     * sweeps; it may be early (a stopped timer) but is never late, so a tick
     * before it has no gap timeout to fire. */
    uint64_t next_deadline_us;

    /* Stats of destroyed flows, so mqvpn_reorder_rx_get_stats reports
     * lifetime totals. */
    mqvpn_reorder_stats_t evicted_stats;

    int delivering; /* on_packet and tick calls in progress */
    int dead;       /* freed by a deliver: the outermost call releases it */
};

/* The single place that sums stats: add each new field here. */
void
mqvpn_reorder_stats_accumulate(mqvpn_reorder_stats_t *dst,
                               const mqvpn_reorder_stats_t *src)
{
    dst->delivered_count += src->delivered_count;
    dst->too_late_drop_count += src->too_late_drop_count;
    dst->too_far_ahead_drop_count += src->too_far_ahead_drop_count;
    dst->duplicate_drop_count += src->duplicate_drop_count;
    dst->per_flow_limit_drop_count += src->per_flow_limit_drop_count;
    dst->pool_drop_count += src->pool_drop_count;
    dst->reset_discard_count += src->reset_discard_count;
    dst->gap_count += src->gap_count;
    dst->gap_filled_count += src->gap_filled_count;
    dst->gap_timeout_count += src->gap_timeout_count;
    dst->gap_overflow_count += src->gap_overflow_count;
    dst->gap_demote_count += src->gap_demote_count;
    dst->gap_reset_count += src->gap_reset_count;
    dst->ack_demote_count += src->ack_demote_count;
    for (unsigned i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        dst->residence_bucket[i] += src->residence_bucket[i];
    if (src->residence_max_us > dst->residence_max_us)
        dst->residence_max_us = src->residence_max_us;
    dst->window_slide_count += src->window_slide_count;
}

/* ─────────────────────────── flow table ───────────────────────────────────
 *
 * 5-tuple-keyed hash table with chaining, plus a recency list ordered by
 * last_progress_us. The bucket array starts small and doubles with n_flows up
 * to a size picked from cfg.max_flows (load factor ~1, like the TX table), so
 * a large MaxFlows costs memory only once that many flows exist.
 */

#define MQVPN_RX_BUCKETS_INIT 1024u      /* power of two */
#define MQVPN_RX_BUCKETS_MAX  (1u << 20) /* same ceiling as the TX table */

/* Power-of-two bucket count for `max_flows` (0 = uncapped table). */
static uint32_t
rx_pick_max_buckets(uint32_t max_flows)
{
    uint32_t n = 16;
    while ((max_flows == 0 || n < max_flows) && n < MQVPN_RX_BUCKETS_MAX) {
        n <<= 1;
    }
    return n;
}

static uint32_t
flow_bucket(const mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key)
{
    return (uint32_t)(mqvpn_flow_key_hash(key, rx->hash_seed) & (rx->n_buckets - 1));
}

static mqvpn_reorder_flow_t *
flow_lookup(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key)
{
    for (mqvpn_reorder_flow_t *f = rx->buckets[flow_bucket(rx, key)]; f; f = f->next) {
        if (mqvpn_flow_key_eq(&f->key, key)) {
            return f;
        }
    }
    return NULL;
}

static void
lru_unlink(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    if (f->lru_prev) {
        f->lru_prev->lru_next = f->lru_next;
    } else {
        rx->lru_head = f->lru_next;
    }
    if (f->lru_next) {
        f->lru_next->lru_prev = f->lru_prev;
    } else {
        rx->lru_tail = f->lru_prev;
    }
    f->lru_prev = NULL;
    f->lru_next = NULL;
}

static void
lru_append(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    f->lru_next = NULL;
    f->lru_prev = rx->lru_tail;
    if (rx->lru_tail) {
        rx->lru_tail->lru_next = f;
    } else {
        rx->lru_head = f;
    }
    rx->lru_tail = f;
}

/* last_progress_us just advanced to "now": move the flow to the recent end. */
static void
lru_touch(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    if (rx->lru_tail != f) {
        lru_unlink(rx, f);
        lru_append(rx, f);
    }
}

static void flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f);

/* Unlink `f` from its hash chain and the recency list, then destroy it. The
 * chain walk is O(load factor). */
static void
flow_remove(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    for (mqvpn_reorder_flow_t **pp = &rx->buckets[flow_bucket(rx, &f->key)]; *pp;
         pp = &(*pp)->next) {
        if (*pp == f) {
            *pp = f->next;
            break;
        }
    }
    lru_unlink(rx, f);
    flow_destroy(rx, f);
    rx->n_flows--;
}

/* §13.5: bound the RX flow table. Evict the LRU flow (oldest last_progress_us,
 * the recency-list head) so a peer flooding distinct inner 5-tuples cannot grow
 * the table without bound (the per-flow structs live outside the packet-pool
 * byte budget). An evicted RX flow simply re-inits first-observed on its next
 * packet, so eviction is free — unlike the TX side, which must never force-evict
 * an active flow. O(1). */
static void
evict_lru_flow(mqvpn_reorder_rx_t *rx)
{
    if (rx->lru_head != NULL) {
        flow_remove(rx, rx->lru_head);
    }
}

/* Double the bucket array (rehash) when the load factor reaches 1, up to
 * max_buckets. On allocation failure the table keeps working with longer
 * chains. */
static void
maybe_grow_buckets(mqvpn_reorder_rx_t *rx)
{
    if (rx->n_flows < rx->n_buckets || rx->n_buckets >= rx->max_buckets) {
        return;
    }
    uint32_t nb = rx->n_buckets << 1;
    mqvpn_reorder_flow_t **nbk = (mqvpn_reorder_flow_t **)calloc(nb, sizeof(*nbk));
    if (nbk == NULL) {
        return;
    }
    mqvpn_reorder_flow_t **old = rx->buckets;
    uint32_t old_n = rx->n_buckets;
    rx->buckets = nbk;
    rx->n_buckets = nb;
    for (uint32_t i = 0; i < old_n; i++) {
        mqvpn_reorder_flow_t *f = old[i];
        while (f) {
            mqvpn_reorder_flow_t *next = f->next;
            uint32_t b = flow_bucket(rx, &f->key);
            f->next = nbk[b];
            nbk[b] = f;
            f = next;
        }
    }
    free(old);
}

/* New flows cold-start on their first packet. Returns NULL on OOM. */
static mqvpn_reorder_flow_t *
flow_get_or_create(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key)
{
    mqvpn_reorder_flow_t *f = flow_lookup(rx, key);
    if (f) {
        return f;
    }
    /* §13.5: enforce the flow-table cap before creating. max_flows == 0 = no
     * cap. */
    if (rx->cfg.max_flows > 0 && rx->n_flows >= rx->cfg.max_flows) {
        evict_lru_flow(rx);
    }
    f = (mqvpn_reorder_flow_t *)calloc(1, sizeof(*f));
    if (!f) {
        return NULL;
    }
    f->key = *key;
    f->initialized = 0;
    /* Same rule match as the wait == 0 check in rx_on_packet. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, key);
        uint32_t cap = r ? r->resolved_cap : rx->cfg.cap_packets_per_flow;
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        ring_init(&f->buffer, cap);
        f->buffer.mem_acct = &rx->ring_bytes_used; /* §13.2: charged to the pool */
        f->wait_ms = wait_ms;
    }
    maybe_grow_buckets(rx); /* before picking the bucket: growth rehashes */
    uint32_t idx = flow_bucket(rx, key);
    f->next = rx->buckets[idx];
    rx->buckets[idx] = f;
    lru_append(rx, f);
    rx->n_flows++;
    /* last_progress_us is still 0 here: let the next tick sweep. */
    rx->next_idle_us = 0;
    return f;
}

/* ─────────────────────────── timer helpers ────────────────────────────────
 *
 * One armed timer is one period: it waits for the gaps below `reord`,
 * keeps its deadline until expected reaches `reord` (filled / overflow) or the
 * deadline passes (timeout), then restarts with a new mark if anything is still
 * buffered. These hold between operations, not in the middle of a
 * drain:
 *
 *   gap_timer_active  ⟺  !ring_empty
 *   gap_timer_active  ⟹  expected < reord <= rx_next  ∧  ring_contains(reord-1)
 */

static void
arm_gap_timer(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us,
              uint32_t wait_ms)
{
    f->gap_timer_active = 1;
    f->gap_armed_us = now_us;
    f->gap_deadline_us = now_us + (uint64_t)wait_ms * 1000ULL;
    if (f->gap_deadline_us < rx->next_deadline_us)
        rx->next_deadline_us = f->gap_deadline_us;
}

static void
stop_gap_timer(mqvpn_reorder_flow_t *f)
{
    f->gap_timer_active = 0;
}

/* After expected advanced, end the period on `end_counter` if expected
 * reached the mark or the buffer drained (the latter implies the former, but
 * keeps the invariant obvious). */
static void
period_end_if_done(mqvpn_reorder_flow_t *f, uint64_t *end_counter)
{
    if (f->gap_timer_active && (ring_empty(&f->buffer) || f->expected >= f->reord)) {
        (*end_counter)++;
        stop_gap_timer(f);
    }
}

/* With the timer stopped and packets still buffered, start a new period
 * whose cohort is everything missing below rx_next. */
static void
period_start_if_needed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (!f->gap_timer_active && !ring_empty(&f->buffer)) {
        f->reord = f->rx_next;
        arm_gap_timer(rx, f, now_us, f->wait_ms);
        f->stats.gap_count++;
    }
}

/* ───────────────── deliver helpers + contiguous drain ──────────────────────
 */

/* Record the latency the buffer added to one delivered packet (0 if in order). */
static void
record_residence(mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    /* A clock that steps back counts as 0, not a huge residence. */
    uint64_t residence_us = (now_us > enq_us) ? (now_us - enq_us) : 0;
    unsigned i = 0;
    while (i < MQVPN_REORDER_LAT_BUCKETS - 1 && residence_us > reorder_lat_bound_us[i])
        i++;
    f->stats.residence_bucket[i]++;
    if (residence_us > f->stats.residence_max_us)
        f->stats.residence_max_us = residence_us;
}

/* qth percentile in ms from `lo_bucket` up (1 skips in-order packets). Reports
 * the bucket's upper bound, or the exact max for the overflow bucket. */
static double
lat_percentile(const mqvpn_reorder_stats_t *st, double q, unsigned lo_bucket)
{
    uint64_t total = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        total += st->residence_bucket[i];
    if (total == 0) return 0.0;
    /* approximate ceil */
    uint64_t target = (uint64_t)(q * (double)total + 0.999999);
    if (target == 0) target = 1; /* guards q==0 callers */
    uint64_t cum = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++) {
        cum += st->residence_bucket[i];
        if (cum >= target) {
            if (i == MQVPN_REORDER_LAT_BUCKETS - 1)
                return (double)st->residence_max_us / 1000.0;
            return (double)reorder_lat_bound_us[i] / 1000.0;
        }
    }
    return (double)st->residence_max_us / 1000.0;
}

double
mqvpn_reorder_latency_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 0);
}

double
mqvpn_reorder_latency_buffered_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 1);
}

uint64_t
mqvpn_reorder_stats_layout_id(void)
{
    return MQVPN_REORDER_STATS_LAYOUT_ID;
}

static void
deliver_pkt(mqvpn_reorder_rx_t *rx, const uint8_t *pkt, size_t len,
            mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    if (!rx->dead) rx->deliver(pkt, len, rx->deliver_ctx);
    f->stats.delivered_count++;
    record_residence(f, now_us, enq_us);
}

/* Uncharge and free a copy leaving the ring. */
static void
pool_release(mqvpn_reorder_rx_t *rx, void *pkt, uint16_t len)
{
    if (rx->pool_bytes_used >= len) {
        rx->pool_bytes_used -= len;
    } else {
        rx->pool_bytes_used = 0; /* defensive: never underflow */
    }
    free(pkt);
}

/* Free a flow and its buffered copies, keeping its stats (eviction, teardown). */
static void
flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    mqvpn_reorder_stats_accumulate(&rx->evicted_stats,
                                   &f->stats); /* preserve lifetime totals */
    if (f->buffer.slots != NULL) {
        for (uint32_t j = 0; j < f->buffer.size; j++) {
            if (f->buffer.slots[j].pkt != NULL) {
                pool_release(rx, f->buffer.slots[j].pkt, f->buffer.slots[j].len);
            }
        }
    }
    ring_free(&f->buffer);
    free(f);
}

/* Deliver the contiguous run that starts at expected. */
static void
drain_contiguous(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint16_t len = 0;
    uint64_t enq = 0;
    void *pkt;
    while ((pkt = ring_remove(&f->buffer, f->expected, &len, &enq)) != NULL) {
        deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
        pool_release(rx, pkt, len);
        f->expected++;
    }
}

/* ───────────────── timeout handler + overflow flush ────────────────────────
 *
 * Both deliver in ascending order and skip missing seqs. The timeout skips every
 * gap below `reord`; the overflow flush skips only the head gap.
 */

/* Skip the head gap and drain. The buffer must be non-empty. */
static void
skip_to_lowest_and_drain(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
    if (lowest > f->expected) {
        f->expected = lowest; /* O(1) skip past the missing seq(s) */
    }
    drain_contiguous(rx, f, now_us);
    f->last_progress_us = now_us;
}

/* Deliver everything below the mark, skipping gaps, then the run from
 * the mark on; start a new period if anything is still buffered. Each
 * loop delivers at least one packet, since reord-1 stays buffered while
 * expected < reord. */
static void
on_gap_timeout(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (ring_empty(&f->buffer)) { /* unreachable by the invariant */
        stop_gap_timer(f);
        return;
    }
    f->stats.gap_timeout_count++; /* this period ends by timeout */

    while (!ring_empty(&f->buffer) && f->expected < f->reord) {
        f->expected =
            ring_lowest_seq(&f->buffer, f->expected); /* < reord: reord-1 is buffered */
        drain_contiguous(rx, f, now_us);              /* may run on past reord */
    }
    f->last_progress_us = now_us;

    stop_gap_timer(f);
    period_start_if_needed(rx, f, now_us);
}

/* Skip the head gap to free space. The buffer must be non-empty (with
 * an empty buffer a limit hit is a drop).
 *
 * The period ends as overflow only if expected reached the mark; otherwise it
 * keeps its deadline. A new mark is taken before the arriving packet is
 * inserted, so a gap that packet opens belongs to the next period (bounded by
 * 2W). */
static void
overflow_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    skip_to_lowest_and_drain(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* §13.4 window slide: `seq` lies at or beyond expected + cap. Dropping it left
 * the window where it was, and expected only moves when buffered packets
 * drain: a flow that lost cap or more packets in a row with nothing buffered
 * then dropped every later packet, and under heavy loss the window crawled one
 * gap per wait_ms while nearly every arrival fell beyond it. The flow keeps
 * sending, so idle eviction never rescued it. Move the window instead so that
 * seq is its last slot: deliver every buffered packet below the new origin in
 * ascending order, giving up their gaps as a timeout does, then drain the run
 * that starts at the origin. Like overflow_flush, the slide ends the armed
 * period as overflow only if it carried expected to the mark, and a new period
 * starts if anything is still buffered (§12.2). */
static void
slide_window_to(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                uint64_t now_us)
{
    uint64_t origin = seq - f->buffer.cap + 1;
    uint64_t delivered = f->stats.delivered_count;
    /* Every buffered seq lies in [expected, expected + size), so the scan
     * stops at the ring size however far the window moves. */
    uint64_t end = origin;
    if (end - f->expected > f->buffer.size) {
        end = f->expected + f->buffer.size;
    }
    for (uint64_t s = f->expected; s < end && !ring_empty(&f->buffer); s++) {
        uint16_t len = 0;
        uint64_t enq = 0;
        void *pkt = ring_remove(&f->buffer, s, &len, &enq);
        if (pkt != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
            pool_release(rx, pkt, len);
        }
    }
    f->expected = origin;
    drain_contiguous(rx, f, now_us);
    f->stats.window_slide_count++;
    /* Only a delivery counts as progress, so a flow whose arrivals are then
     * refused still idles out instead of sliding forever. */
    if (f->stats.delivered_count != delivered) {
        f->last_progress_us = now_us;
    }
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* ─────────────────── FLOW_RESET buffer discard + reset ─────────────────────
 *
 * FLOW_RESET starts a new seq space, so the old epoch's buffered packets are
 * dropped, not delivered (unlike overflow_flush and the demote flush).
 */

/* Drop the old epoch's buffer, free the ring and stop the timer. At a genuine
 * reset the buffer is normally already empty. */
static void
discard_buffer_for_reset(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    if (f->gap_timer_active) {
        f->stats.gap_reset_count++; /* armed period ended by reset (usually 0) */
    }
    if (f->buffer.slots != NULL) {
        for (uint32_t i = 0; i < f->buffer.size; i++) {
            struct slot *s = &f->buffer.slots[i];
            if (s->pkt != NULL) {
                pool_release(rx, s->pkt, s->len); /* drop, NOT deliver */
                f->stats.reset_discard_count++;
                s->pkt = NULL;
            }
        }
    }
    stop_gap_timer(f);
    f->rx_next = 0; /* the new epoch's seqs may be far below the old ones */
    f->reord = 0;
    ring_free(&f->buffer); /* cap preserved */
}

/* Discard the old epoch and reclassify the flow from scratch. The
 * caller sets expected / initialized. */
static void
reset_reorder_flow(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    discard_buffer_for_reset(rx, f);
    f->pass_through = 0;
    f->classify_seen = 0;
    f->classify_large = 0;
}

/* ───────────────── ACK-direction demotion classifier ──────────────────────
 *
 * Watches the first `classify_window` real-traffic packets of a flow, sized by
 * inner UDP payload so IPv4/IPv6 header sizes do not skew it. If at most
 * ack_demote_max_large_packets were large (a count, tolerating a few client
 * Initials), the flow is the ACK direction and is demoted.
 */

typedef enum {
    CLASSIFY_UNCHANGED,
    CLASSIFY_DEMOTED, /* caller flushes and sets pass_through */
} classify_result;

/* Inner UDP payload length of an already-parsed UDP packet; 0 if
 * there is none. */
static uint32_t
inner_udp_payload_len(const uint8_t *pkt, uint16_t len)
{
    if (len < 1) {
        return 0;
    }
    uint8_t version = (uint8_t)(pkt[0] >> 4);
    size_t hdr = 0;
    if (version == 4) {
        if (len < 20) {
            return 0;
        }
        hdr = (size_t)(pkt[0] & 0x0f) * 4; /* IHL words → bytes */
    } else if (version == 6) {
        /* Fixed header only: extension headers are rare on inner UDP and only
         * make the payload look slightly larger. */
        hdr = 40;
    } else {
        return 0;
    }
    size_t l4 = hdr + 8; /* + UDP header */
    if ((size_t)len <= l4) {
        return 0;
    }
    return (uint32_t)((size_t)len - l4);
}

/* Count one real-traffic packet; on the window's last packet return
 * CLASSIFY_DEMOTED if few were large. Judges only: the caller acts on it. */
static classify_result
classify_update(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                uint16_t len)
{
    if (rx->cfg.eval_force_no_demotion) {
        return CLASSIFY_UNCHANGED; /* eval determinism: never demote */
    }
    if (f->classify_seen >= rx->cfg.classify_window) {
        return CLASSIFY_UNCHANGED; /* already judged */
    }
    f->classify_seen++;
    if (inner_udp_payload_len(pkt, len) >= rx->cfg.small_packet_threshold_bytes) {
        f->classify_large++;
    }
    if (f->classify_seen == rx->cfg.classify_window) {
        if (f->classify_large <= rx->cfg.ack_demote_max_large_packets) {
            return CLASSIFY_DEMOTED; /* nearly all small → ACK direction */
        }
    }
    return CLASSIFY_UNCHANGED;
}

/* Switch an ACK-direction flow to pass-through in the same seq space:
 * deliver everything buffered in ascending order, skipping gaps, then free the
 * ring. The current packet was already handled by step 3. */
static void
flush_buffer_for_demote(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (f->gap_timer_active) {
        f->stats.gap_demote_count++; /* armed period ended by demote flush */
    }
    while (!ring_empty(&f->buffer)) {
        uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
        f->expected = lowest; /* skip the gap; ascending delivery from here */
        uint16_t plen = 0;
        uint64_t enq = 0;
        void *pkt;
        while ((pkt = ring_remove(&f->buffer, f->expected, &plen, &enq)) != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, plen, f, now_us, enq);
            pool_release(rx, pkt, plen);
            f->expected++;
        }
    }
    f->last_progress_us = now_us;
    stop_gap_timer(f);
    ring_free(&f->buffer); /* pass-through: ring no longer needed */
}

/* ─────────────────────── buffer_admit + process ───────────────────────────
 */

/* §13.5 per-flow limit predicate: would admitting `len` more bytes push the flow
 * past its byte budget (max_buffer_bytes_per_flow)? The §13.5 packet-count
 * limit needs no check of its own: every buffered seq lies in
 * (expected, expected + cap) — the far-ahead gate bounds the span and expected
 * itself is never buffered — so count <= cap - 1 always holds. */
static int
would_exceed_per_flow_limits(const mqvpn_reorder_rx_t *rx, const mqvpn_reorder_flow_t *f,
                             uint16_t len)
{
    assert(f->buffer.count < f->buffer.cap);
    if (f->buffer.bytes + len > rx->cfg.max_buffer_bytes_per_flow) {
        return 1;
    }
    return 0;
}

/* §13.2 global pool: would charging `bytes` more (packet bytes plus any ring
 * growth) exceed the shared byte budget? */
static int
pool_would_exhaust(const mqvpn_reorder_rx_t *rx, uint64_t bytes)
{
    return rx->pool_bytes_used + rx->ring_bytes_used + bytes >
           rx->cfg.global_max_buffer_bytes;
}

/* Buffer an ahead packet that passed every check; REORDER_DROPPED_LIMIT on OOM. */
static reorder_process_result
buffer_insert_committed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                        const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    void *copy = malloc(len);
    if (!copy) {
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    memcpy(copy, pkt, len);

    if (ring_insert(&f->buffer, seq, copy, len, f->expected, now_us) != 0) {
        free(copy);
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    rx->pool_bytes_used += len; /* charge after a successful insert */
    f->last_progress_us = now_us;
    /* Only after a successful insert, so reord-1 is always buffered. */
    if (seq + 1 > f->rx_next) {
        f->rx_next = seq + 1;
    }
    period_start_if_needed(rx, f, now_us);
    return REORDER_BUFFERED;
}

/* Deliver the expected packet and the run behind it (ends the period as
 * filled once the mark is reached). */
static reorder_process_result
deliver_in_order(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                 uint16_t len, uint64_t now_us)
{
    deliver_pkt(rx, pkt, len, f, now_us, now_us);
    f->expected++;
    f->last_progress_us = now_us;
    drain_contiguous(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_filled_count);
    period_start_if_needed(rx, f, now_us);
    return REORDER_DELIVERED;
}

/* Re-check the packet after an overflow_flush moved expected. It cannot
 * be beyond the window. REORDER_BUFFERED means "still ahead, admit it". */
static reorder_process_result
reclassify_after_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (seq < f->expected) {
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE;
    }
    if (seq == f->expected) {
        return deliver_in_order(rx, f, pkt, len, now_us);
    }
    if (ring_contains(&f->buffer, seq)) {
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    return REORDER_BUFFERED; /* caller falls through to a fresh limit/pool admit */
}

/* Admit an in-window ahead packet. Duplicates are dropped. On a limit
 * hit, flush the head gap and re-check; with an empty buffer
 * there is nothing to flush, so drop. */
static reorder_process_result
buffer_admit(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (ring_contains(&f->buffer, seq)) { /* duplicate */
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT; /* believe the first arrival; not classified */
    }

    /* --- per-flow limit (count / bytes) --- */
    if (would_exceed_per_flow_limits(rx, f, len)) {
        if (ring_empty(&f->buffer)) { /* overflow_flush needs a non-empty buffer */
            f->stats.per_flow_limit_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us);
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r; /* late / in-order+drain / duplicate resolved it */
        }
        /* One flush frees at least one packet but not necessarily `len` bytes:
         * re-check before falling through, like the pool branch below. */
        if (would_exceed_per_flow_limits(rx, f, len)) {
            f->stats.per_flow_limit_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        /* still an in-window ahead packet → fall through to pool + insert below */
    }

    /* --- global pool (§13.2): the packet copy plus any slot-array growth its
     * span needs (the array follows the peer-chosen span, so it is charged
     * like buffered bytes and cannot outgrow the budget) --- */
    if (pool_would_exhaust(rx, len + ring_growth_bytes(&f->buffer, seq - f->expected))) {
        if (ring_empty(&f->buffer)) { /* no room to free by flushing self */
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us);
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r;
        }
        /* still no space → drop (expected moved: recompute the growth) */
        if (pool_would_exhaust(rx,
                               len + ring_growth_bytes(&f->buffer, seq - f->expected))) {
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
    }

    return buffer_insert_committed(rx, f, seq, pkt, len, now_us);
}

/* Cold start / in order / late / ahead. */
static reorder_process_result
process_reorder_packet(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (!f->initialized) { /* cold start (FLOW_RESET-all-loss fallback) */
        f->initialized = 1;
        f->expected = seq;
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->expected++;
        f->last_progress_us = now_us;
        return REORDER_DELIVERED;
    }

    /* far ahead: move the window so seq is its last slot (§13.4). With cap 1
     * that makes seq the expected one; otherwise it is admitted below. Works
     * even when slots==NULL (§24.9). */
    if (seq > f->expected && ring_far_ahead(&f->buffer, seq, f->expected)) {
        slide_window_to(rx, f, seq, now_us);
    }

    if (seq == f->expected) { /* in-order */
        return deliver_in_order(rx, f, pkt, len, now_us);
    }

    if (seq < f->expected) { /* late */
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE; /* last_progress NOT updated */
    }

    /* --- ahead, in-window --- */
    return buffer_admit(rx, f, seq, pkt, len, now_us);
}

/* Dispatch, in order: 1. FLOW_RESET, 2. pass-through, 3. reorder,
 * 4. classify and demote. */
static void
on_reordered(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq, uint8_t flags,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    f->last_seen_us = now_us;

    /* 1. FLOW_RESET: honored only on a new flow or after the
     *    idle grace. A genuine reset follows sender idle eviction; a reset mark
     *    inside a burst is ignored (and late-dropped if seq < expected). */
    if (flags & MQVPN_REORDER_FLAG_RESET) {
        uint64_t grace_us = (uint64_t)rx->cfg.reset_idle_grace_ms * 1000ULL;
        /* A clock that steps back must not look idle. */
        if (!f->initialized ||
            (now_us > f->last_progress_us && (now_us - f->last_progress_us) > grace_us)) {
            reset_reorder_flow(rx, f);
            f->initialized = 1;
            f->expected = seq;
            deliver_pkt(rx, pkt, len, f, now_us, now_us);
            f->expected++;
            f->last_progress_us = now_us;
            return;
        }
    }

    /* 2. Demoted flow (mode B): deliver without looking at seq. After
     *    step 1 so a reset can un-demote it. */
    if (f->pass_through) {
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->last_progress_us = now_us;
        return;
    }

    reorder_process_result res = process_reorder_packet(rx, f, seq, pkt, len, now_us);

    /* 4. ACK demotion. Limit, pool and duplicate drops are not real
     *    traffic and do not feed the classifier. */
    if (res == REORDER_DELIVERED || res == REORDER_BUFFERED ||
        res == REORDER_DROPPED_LATE) {
        if (classify_update(rx, f, pkt, len) == CLASSIFY_DEMOTED) {
            flush_buffer_for_demote(rx, f, now_us);
            f->pass_through = 1;
            f->stats.ack_demote_count++;
        }
    }
}

/* ───────────────────────────── public API ─────────────────────────────── */

mqvpn_reorder_rx_t *
mqvpn_reorder_rx_new(const mqvpn_reorder_config_t *cfg, uint64_t hash_seed,
                     mqvpn_reorder_deliver_fn deliver, void *deliver_ctx)
{
    if (!cfg || !deliver || mqvpn_reorder_config_validate(cfg) != 0) {
        return NULL;
    }
    mqvpn_reorder_rx_t *rx = (mqvpn_reorder_rx_t *)calloc(1, sizeof(*rx));
    if (!rx) {
        return NULL;
    }
    rx->cfg = *cfg;
    /* Defensive ceiling on the per-flow window: the slot array costs
     * RING_SLOT_BYTES(cap) per flow at full span. Both caps are powers of two,
     * so the clamp keeps the validated invariant. */
    if (rx->cfg.cap_packets_per_flow > MQVPN_REORDER_CAP_MAX) {
        rx->cfg.cap_packets_per_flow = MQVPN_REORDER_CAP_MAX;
    }
    /* Resolve each rule's effective (wait,cap) AFTER the global validate above and
     * the cfg copy. validate is global-only and runs pre-finalize (it would see
     * resolved_cap==0 otherwise); finalize fills resolved_wait_ms/resolved_cap with
     * rule-explicit > global-explicit > preset > builtin precedence. This is the
     * single production finalize site — rx_new is always built (INI/JSON/builder
     * all flow through here), so per-flow resolution below can rely on it. */
    mqvpn_reorder_config_finalize(&rx->cfg);
    for (int i = 0; i < rx->cfg.n_rules; i++) { /* a rule-explicit cap, same ceiling */
        if (rx->cfg.rules[i].resolved_cap > MQVPN_REORDER_CAP_MAX) {
            rx->cfg.rules[i].resolved_cap = MQVPN_REORDER_CAP_MAX;
        }
    }
    rx->hash_seed = hash_seed;
    rx->deliver = deliver;
    rx->deliver_ctx = deliver_ctx;
    rx->next_deadline_us = UINT64_MAX;
    rx->max_buckets = rx_pick_max_buckets(rx->cfg.max_flows);
    rx->n_buckets =
        MQVPN_RX_BUCKETS_INIT < rx->max_buckets ? MQVPN_RX_BUCKETS_INIT : rx->max_buckets;
    rx->buckets = (mqvpn_reorder_flow_t **)calloc(rx->n_buckets, sizeof(*rx->buckets));
    if (!rx->buckets) {
        free(rx);
        return NULL;
    }
    return rx;
}

/* Bookkeeping after a packet was processed: keep the recency list ordered by
 * last_progress_us, and lower the cached earliest deadline if the flow's gap
 * timer is armed (a packet is the only thing besides tick that arms one). Every
 * last_progress_us update writes the current now_us, so "changed" means "most
 * recent". */
static void
rx_after_flow_update(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f,
                     uint64_t progress_before)
{
    if (f->last_progress_us != progress_before) {
        lru_touch(rx, f);
    }
    if (f->gap_timer_active && f->gap_deadline_us < rx->next_deadline_us) {
        rx->next_deadline_us = f->gap_deadline_us;
    }
}

void
mqvpn_reorder_rx_free(mqvpn_reorder_rx_t *rx)
{
    if (!rx) {
        return;
    }
    if (rx->delivering) {
        rx->dead = 1;
        return;
    }
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        mqvpn_reorder_flow_t *f = rx->buckets[i];
        while (f) {
            mqvpn_reorder_flow_t *next = f->next;
            flow_destroy(rx, f);
            f = next;
        }
    }
    free(rx->buckets);
    free(rx);
}

static void
rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload, size_t len, uint64_t now_us)
{
    uint8_t flags = 0;
    uint64_t seq = 0;
    if (mqvpn_reorder_wire_decode(payload, len, &flags, &seq) != 0) {
        return; /* datagram shorter than header */
    }
    const uint8_t *inner = payload + MQVPN_REORDER_HDR_LEN;
    size_t inner_len = len - MQVPN_REORDER_HDR_LEN;
    if (inner_len == 0 || inner_len > UINT16_MAX) {
        return; /* nothing to deliver / oversized */
    }

    /* Mode A: wait 0 passes through with no flow state. With rules this
     * is decided per flow below, since a rule may set a non-zero wait. */
    if (rx->cfg.max_wait_ms == 0 && rx->cfg.n_rules == 0) {
        rx->deliver(inner, inner_len, rx->deliver_ctx);
        return;
    }

    /* TX stamps only parseable UDP, so anything else is dropped. */
    mqvpn_flow_key_t key;
    if (mqvpn_reorder_parse_5tuple(inner, inner_len, &key) != 0) {
        return;
    }

    /* Mode A, per flow. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, &key);
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        if (wait_ms == 0) {
            rx->deliver(inner, inner_len, rx->deliver_ctx);
            return;
        }
    }

    mqvpn_reorder_flow_t *f = flow_get_or_create(rx, &key);
    if (!f) {
        return; /* OOM: drop */
    }
    uint64_t progress_before = f->last_progress_us;
    on_reordered(rx, f, seq, flags, inner, (uint16_t)inner_len, now_us);
    rx_after_flow_update(rx, f, progress_before);
}

static void
rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us)
{
    /* Population early-return: the sweep below walks every flow, and the caller
     * (mqvpn_client_tick / mqvpn_server_tick) fires per event-loop iteration —
     * potentially thousands of times per second under load. With no flows
     * there is nothing to time out or evict, so skip it entirely. Same pattern
     * as mqvpn_tcp_lane_tick's n_tcp_flows==0 gate. */
    if (rx->n_flows == 0) {
        rx->next_deadline_us = UINT64_MAX;
        return;
    }

    /* The pass runs only once the earliest armed gap deadline
     * (next_deadline_us) or the earliest idle eviction (next_idle_us) may
     * have passed; it recomputes both bounds exactly, including timers it
     * re-arms. */
    if (now_us < rx->next_deadline_us && now_us < rx->next_idle_us) {
        return;
    }
    rx->next_deadline_us = UINT64_MAX;
    rx->next_idle_us = UINT64_MAX;

    /* One pass over the recency list (flows are independent, so per-flow order
     * of the two steps is all that matters). A timed-out flow moves to the tail
     * and a stale one is removed; `next` is read first and the walk is bounded
     * by the starting population, so each flow is visited exactly once. */
    uint64_t idle_us = (uint64_t)rx->cfg.ingress_idle_timeout_sec * 1000000ULL;
    uint32_t n = rx->n_flows;
    mqvpn_reorder_flow_t *next = rx->lru_head;
    for (uint32_t k = 0; k < n && next != NULL; k++) {
        mqvpn_reorder_flow_t *f = next;
        next = f->lru_next;

        /* §12.1: (a) fire the gap timeout if its deadline has passed. */
        if (f->gap_timer_active && f->gap_deadline_us <= now_us) {
            uint64_t progress_before = f->last_progress_us;
            on_gap_timeout(rx, f, now_us);
            if (f->last_progress_us != progress_before) {
                lru_touch(rx, f);
            }
        }

        /* §14 / §14.2(c): (b) idle eviction on last_progress_us. A flow that
         * makes no progress (e.g. all K reset packets lost → stuck blackhole)
         * goes stale and is evicted here; its next packet re-inits via
         * cold-start (first-observed). This is the guaranteed reset backstop.
         * wrap-safe: a backwards-clock blip must NOT spuriously evict a live
         * flow (§14 / §14.2(c)). */
        if (now_us > f->last_progress_us && (now_us - f->last_progress_us) > idle_us) {
            flow_remove(rx, f);
            continue;
        }

        if (f->gap_timer_active && f->gap_deadline_us < rx->next_deadline_us) {
            rx->next_deadline_us = f->gap_deadline_us;
        }
        /* Evicted on the first tick strictly after this. */
        uint64_t idle_at = f->last_progress_us + idle_us + 1;
        if (idle_at < rx->next_idle_us) rx->next_idle_us = idle_at;
    }
}

void
mqvpn_reorder_rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload, size_t len,
                           uint64_t now_us)
{
    rx->delivering++;
    rx_on_packet(rx, payload, len, now_us);
    if (--rx->delivering == 0 && rx->dead) mqvpn_reorder_rx_free(rx);
}

void
mqvpn_reorder_rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us)
{
    rx->delivering++;
    rx_tick(rx, now_us);
    if (--rx->delivering == 0 && rx->dead) mqvpn_reorder_rx_free(rx);
}

uint64_t
mqvpn_reorder_rx_next_deadline_us(const mqvpn_reorder_rx_t *rx)
{
    return rx ? rx->next_deadline_us : UINT64_MAX;
}

void
mqvpn_reorder_rx_get_stats(const mqvpn_reorder_rx_t *rx, mqvpn_reorder_stats_t *out)
{
    if (!rx || !out) {
        return;
    }
    /* Lifetime totals: evicted flows plus live ones. */
    *out = rx->evicted_stats;
    for (const mqvpn_reorder_flow_t *f = rx->lru_head; f; f = f->lru_next) {
        mqvpn_reorder_stats_accumulate(out, &f->stats);
    }
}

void
mqvpn_reorder_rx_set_force_no_demotion(mqvpn_reorder_rx_t *rx, int force)
{
    if (rx) {
        rx->cfg.eval_force_no_demotion = force ? 1 : 0; /* eval determinism */
    }
}
