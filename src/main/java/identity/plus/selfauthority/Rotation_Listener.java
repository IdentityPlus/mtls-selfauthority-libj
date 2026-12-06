/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority;

import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * Receives a notification each time an ID is checked for rotation: when a new ID has been saved to its
 * wallet (and, for the agent ID, taken into use), and when no new ID was issued. Register it with
 * {@link identity.plus.Selfauthority#on_rotation(Rotation_Listener)}.
 *
 * Typical use: reload a component that reads the ID from disk on its own, such as a TLS terminator
 * or a sidecar serving the service ID. Listeners run on the thread that performed the rotation;
 * an exception thrown by a listener is logged and does not affect the rotation or other listeners.
 */
@FunctionalInterface
public interface Rotation_Listener {

    /**
     * Called after each rotation check.
     *
     * @param kind      which ID was checked, and whether it was rotated ({@code AGENT}, {@code SERVICE})
     *                  or not ({@code AGENT_NOOP}, {@code SERVICE_NOOP})
     * @param identity  for a rotation, the new ID: it contains secret material, do not log its fields.
     *                  For a no-op, the response without an ID: its {@link MTLS_ID#error()} says why
     *                  nothing was issued, and {@link MTLS_ID#issued()} is false
     */
    void rotated(Rotation_Event kind, MTLS_ID identity);
}