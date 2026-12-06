/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority;

/**
 * What a {@link Rotation_Listener} is notified about: which ID was checked, and whether a new one was issued.
 */
public enum Rotation_Event {
    /** A new agent ID (the one {@link identity.plus.Selfauthority} presents on its own mTLS connections) was saved and taken into use. */
    AGENT,
    /** A new service ID was issued through {@link identity.plus.Perimeter} and saved to the service wallet. */
    SERVICE,
    /** The agent ID was checked and not rotated, usually because no renewal was due; the ID passed says why. */
    AGENT_NOOP,
    /** The service ID was checked and not rotated, usually because no renewal was due; the ID passed says why. */
    SERVICE_NOOP
}