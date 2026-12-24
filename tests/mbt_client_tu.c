// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/mbt_client_tu.c — a private copy of src/mqvpn_client.c whose stateful
 * xquic calls go to the scripted fake (tests/fake_xquic.c), plus read-only
 * accessors for tests/test_path_slot_mbt.c and
 * tests/test_path_table_seq.c. */
#include "fake_xquic_redirect.h"

#include "../src/mqvpn_client.c"

#include "mbt_client_tu.h"

const path_entry_t *
mbt_slot(const mqvpn_client_t *c, int idx)
{
    return &c->paths[idx];
}

int
mbt_n_paths(const mqvpn_client_t *c)
{
    return c->n_paths;
}

int
mbt_multipath_ready(const mqvpn_client_t *c)
{
    return c->multipath_ready;
}

int
mbt_hold(const mqvpn_client_t *c)
{
    return c->hold_extra_paths;
}

int
mbt_primary_idx(const mqvpn_client_t *c)
{
    return c->primary_path_idx;
}

uint32_t
mbt_wait_mask(const mqvpn_client_t *c)
{
    return c->wait_path_id_mask;
}

int
mbt_backup_flag_seen(const mqvpn_client_t *c)
{
    /* this fork keeps no such field: a backup path is one with the flag */
    for (int i = 0; i < c->n_paths; i++)
        if (c->paths[i].flags & MQVPN_PATH_FLAG_BACKUP) return 1;
    return 0;
}

mbt_slot_view_t
mbt_slot_view(const mqvpn_client_t *c, int idx)
{
    const path_entry_t *p = &c->paths[idx];
    return (mbt_slot_view_t){.state = path_lifecycle_name(p->state),
                             .live = p->xquic_path_live,
                             .id = p->xqc_path_id,
                             .attached = p->transport_attached,
                             .handle = p->handle};
}

void
mbt_canary_bad_transition(mqvpn_client_t *c)
{
    client_set_state(c, MQVPN_STATE_ESTABLISHED);
}
