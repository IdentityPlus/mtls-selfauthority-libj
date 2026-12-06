/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority.payloads;

/**
 * A record received from the identity + API. Every response carries an {@link Outcome}, which says
 * whether the call succeeded and, if not, why.
 */
public interface API_Response extends API_Object { 

    /**
     * The outcome reported by identity + for this call.
     *
     * @return the outcome
     */
    Outcome outcome(); 
}
