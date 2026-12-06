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
 * What identity + should do for the user when they are redirected to it with an intent (see
 * {@link Intent_Reference}). Intents are used when the service cannot read the user's certificate
 * itself, so the user is redirected to identity +, which can.
 *
 * @since v2
 * @author Stefan Harsan Farr
 */
public enum Intent_Type {
    /** Validate the certificate and return: the service could read the certificate, but identity + reported that it needs validation. */
    validate, 

    /** Check whether the device has a certificate, typically because the service cannot read it itself. Nothing is done if there is none. */
    discover, 

    /** Have this device certified, connecting it or signing up for identity + if necessary, under the brand of the service. */
    enroll, 

    /** Have this device certified and bind the local user to it, connecting it or signing up for identity + if necessary, under the brand of the service. */
    bind,

    /** Have this device certified and bind the local user to it, connecting it or signing up for identity + if necessary, under the brand of the service. */
    assume_ownership,

    /** Establish a relationship with another person. */
    befriend,

    /** Establish a relationship with an organization. */
    contract;
}
