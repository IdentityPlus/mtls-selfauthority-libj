/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority.payloads;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.JsonObject;

/**
 * An intent created with identity +: the reference to an operation the user completes on identity +
 * when this service cannot see the user's certificate itself (for example behind a legacy setup
 * without mutual TLS).
 *
 * The service redirects the user to {@link #compute_redirect(String)}; identity + identifies the user
 * (asking them to enroll the device if needed), completes the intent, and redirects back to the URL
 * configured for the service, with the intent value in the {@value #INTENT_RESPONSE_PARAMETER} query
 * parameter. See {@link identity.plus.Perimeter#create_intent} and
 * {@link identity.plus.Perimeter#consume_intent}, which also bind the intent to the user's session.
 *
 * @param outcome    the outcome of the call
 * @param value      the intent reference; single use, and short lived
 * @param subdomain  the identity + subdomain that handles the intent; empty for the default
 *
 * @since v2
 * @author Stefan Harsan Farr
 */
public record Intent_Reference(Outcome outcome, String value, String subdomain) implements API_Response {
    /** The query parameter that carries the intent value when identity + redirects back to the service. */
    public static final String INTENT_RESPONSE_PARAMETER = "identity-plus-intent";
    
    /**
     * Decodes an intent reference from a v2 response.
     *
     * @param object  the JSON of a v2 intent response
     * @return the intent reference
     */
    public static Intent_Reference from_json(JsonObject object) {
        return Json_Codec.decode(Intent_Reference.class, object);
    }
    
    /**
     * Builds the URL to redirect the user to, for identity + to handle the intent.
     *
     * @param broker  the identity broker domain, for example {@code identity.plus}
     * @return the URL to redirect the user to, for identity + to handle the intent
     */
    public String compute_redirect(String broker) {
        return "https://" + (subdomain == null || subdomain.length() == 0 ? "selfauthority" : subdomain) + "." + broker + "/" + value;
    }
}