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

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.JsonObject;

/**
 * What identity + knows about the identity behind a client certificate, as seen by this service:
 * the answer to "who is this?" on every request, and the result of binding, unbinding or consuming
 * an intent.
 *
 * Cached by {@link identity.plus.Perimeter} (see {@link identity.plus.selfauthority.Perimeter_KV_Store}).
 * {@code user_secret} is secret: do not log it, and do not keep it in plain text in shared storage.
 *
 * @param outcome                   the result of the call; see {@link Outcome}
 * @param local_user_name           the name of the local account bound to this identity, if any
 * @param local_user_id             the ID of the local account bound to this identity, if any
 * @param organizational_reference  the reference of the organization the identity belongs to, if any
 * @param organizational_name       the name of that organization
 * @param organizational_email      the email address of the identity within that organization
 * @param service_roles             the roles the identity has on this service
 * @param user_secret               a secret value shared with this service for this identity; never log it
 * @param trust_sponsors            the identities vouching for this one
 * @param sites_frequented          the number of services this identity is known to
 * @param average_identity_age      the average age of this identity across those services
 * @param max_identity_age          the highest age of this identity across those services
 * @param authorizing_certificate   the serial number of the certificate the profile was requested for
 * @param trust_score               the trust score identity + computes for this identity
 * @param local_trust               the trust this service has placed in the identity
 * @param local_intrusions          the intrusions this service has reported for the identity
 * @param your_guarantees           the guarantees this service has given for the identity
 * @param community_guarantees      the guarantees other services have given for the identity
 * @param custom                    additional values, as key-value pairs
 */
public record Identity_Profile(
                Outcome outcome,
                String local_user_name,
                String local_user_id,
                String organizational_reference,
                String organizational_name,
                String organizational_email,
                List<String> service_roles,
                String user_secret,
                List<String> trust_sponsors,
                BigInteger sites_frequented,
                BigInteger average_identity_age,
                BigInteger max_identity_age,
                BigInteger authorizing_certificate,
                BigDecimal trust_score,
                BigInteger local_trust,
                BigInteger local_intrusions,
                List<String> your_guarantees,
                List<String> community_guarantees,
                Map<String, String> custom
        ) implements API_Response {

    /**
     * Decodes a profile from a v2 response.
     *
     * @param o  the JSON of a v2 profile response
     * @return the profile
     */
    public static Identity_Profile from_json(JsonObject o) { return Json_Codec.decode(Identity_Profile.class, o); }

    /**
     * Final: a problem outcome that does not change on its own (revoked, expired, unknown, intruder
     * and similar), as opposed to PB_0003, where the certificate only needs validation.
     *
     * @return true if the outcome is final
     */
    public boolean is_terminal() {
        return outcome().is_problem() && outcome() != Outcome.PB_0003_Identity_Plus_anonymous_certificate_needs_validation;
    }
    
    /**
     * OK and problem outcomes describe the identity and may be cached; error outcomes describe the
     * call and may not.
     *
     * @return true if the profile may be cached
     */
    public boolean is_cachable() {
        return outcome.is_ok() || outcome.is_problem();
    }
    
    /**
     * Privileged: the identity means something to this service, through a bound local account, an
     * organization or a service role. Privileged profiles are kept longer, refreshed in the
     * background, and served during an outage of the broker.
     *
     * @return true if the profile is privileged
     */
    public boolean is_privileged() {
        return 
            present(local_user_id()) ||
            present(local_user_name()) ||
            present(organizational_reference()) ||
            (service_roles() != null && !service_roles().isEmpty());
    }
    
    private static boolean present(String s) {
        return s != null && !s.isBlank();
    }
}