/*
 * (C) Copyright 2016 Identity+ (https://identity.plus) and others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This code is part of the identity+ API Wrapper suite and it is meant to facilitate
 * access to the identity + ReST Service. While the ReST service is not dependent
 * upon this code, this code shortens implementation time because it wraps regular
 * ReST calls into a more developer friendly package.
 *
 * You are free to make changes to this code to better suite your particular
 * implementation and keep it closed source, however, if you consider the changes are relevant to the
 * the identity + community, please consider donating your changes back to the community.
 *
 * You are permitted to use the identity.plus package names in your fork as long as the
 * code can be used exclusively to connect to the Identity + ReST API services.
 *
 * Please submit bugs or improvement requests at https://identity.plus/
 *
 * Contributors:
 *     Stefan Harsan Farr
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