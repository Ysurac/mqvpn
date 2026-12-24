// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/mbt_dgram_tx_tu.c — a private copy of src/dgram_tx.c whose stateful
 * xquic calls go to the scripted fake (tests/fake_xquic.c), so the client
 * under test never hands a fake handle to the real libxquic. */
#include "fake_xquic_redirect.h"

#include "../src/dgram_tx.c"
