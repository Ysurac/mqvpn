// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* libFuzzer target: raw TUN bytes -> classifier (mqvpn_hybrid_classify) ->
 * lwIP input (mqvpn_lwip_input / mqvpn_lwip_tick). A TUN device can deliver
 * anything, so neither may crash on arbitrary bytes. xquic/H3 is out of scope
 * (the relay only sees streams lwIP already validated), and so is the
 * server's svr_tcp_egress_parse_path (covered by unit tests).
 *
 * An accept callback must be registered: lwIP's default tcp_accept_null
 * asserts on the NULL pcb that tcp_listen_input passes on pcb-pool
 * exhaustion, which would abort the fuzzer.
 *
 * Replay: fuzz_clock is the only time source sys_now() reads, and lwIP
 * timers are compiled out (LWIP_TIMERS=0), so runs are deterministic. g_ctx
 * and lwIP's pcb lists persist across inputs, so a crash that depends on an
 * earlier input may not reproduce from the single artifact; re-run the
 * corpus with the same -seed instead.
 */

#include <stddef.h>
#include <stdint.h>

#include "hybrid/classifier.h"
#include "hybrid/lwip_glue.h"

static mqvpn_lwip_ctx_t *g_ctx;

static uint64_t
fuzz_clock(void *unused)
{
    (void)unused;
    static uint64_t t;
    return t += 1000; /* monotonic, deterministic, no real clock read */
}

/* Same as mqvpn_tcp_lane_lwip_accept's pool-exhaustion branch: always
 * ERR_MEM, no flow table. See the file comment for why it is required. */
static err_t
fuzz_accept_cb(void *arg, struct tcp_pcb *newpcb, err_t err)
{
    (void)arg;
    (void)newpcb;
    (void)err;
    return ERR_MEM;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    /* NULL output_fn: no TUN here; lwIP's output is dropped. */
    g_ctx = mqvpn_lwip_ctx_new(fuzz_clock, NULL, NULL, NULL, 1500);
    if (!g_ctx) {
        return -1;
    }
    mqvpn_lwip_ctx_set_accept_cb(g_ctx, fuzz_accept_cb, NULL);
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > 9500) return 0;

    mqvpn_hybrid_config_t pol;
    mqvpn_hybrid_config_default(&pol);
    pol.enabled = 1;
    pol.tcp_mode = MQVPN_HYBRID_TCP_STREAM;
    /* client_tunnel_subnet[] stays unset, so the tunnel-subnet gate is off. */

    mqvpn_flow_key_t key;
    mqvpn_hybrid_lane_t lane = mqvpn_hybrid_classify(data, size, &pol, &key);
    if (lane == MQVPN_LANE_TCP) mqvpn_lwip_input(g_ctx, data, size);
    mqvpn_lwip_tick(g_ctx);
    return 0;
}
