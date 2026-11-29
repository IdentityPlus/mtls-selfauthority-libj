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

import java.util.Objects;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.JsonObject;

/**
 * A cached identity profile, as kept in the {@link identity.plus.selfauthority.Perimeter_KV_Store}.
 * How long it is kept is decided by the store; these methods decide how it may be used meanwhile:
 * <ul>
 * <li>hot: served as is;</li>
 * <li>warm: served, and refreshed in the background (privileged profiles only);</li>
 * <li>otherwise: fetched again, falling back to the cached profile during an outage of the broker
 *     (privileged profiles only).</li>
 * </ul>
 * An invalidated profile is never served.
 *
 * @param profile         the profile as received from identity +
 * @param received_at     when the fetch of the profile started (system milliseconds)
 * @param invalidated_at  when this profile was invalidated (system milliseconds); 0 if it was not
 */
public record Backup_Identity_Profile(Identity_Profile profile, Long received_at, Long invalidated_at) implements API_Object {

    /** Requires the profile and the reception time; a missing invalidation time means 0. */
    public Backup_Identity_Profile {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(received_at, "received_at");
        invalidated_at = invalidated_at == null ? 0L : invalidated_at;
    }

    /**
     * Returns a copy of this entry, invalidated at {@code now}.
     *
     * @param now  the time of the invalidation (system milliseconds)
     * @return a copy of this entry, invalidated at {@code now}
     */
    public Backup_Identity_Profile invalidated(long now) {
        return new Backup_Identity_Profile(profile(), received_at(), now);
    }

    /**
     * Decodes an entry from the JSON kept in the store.
     *
     * @param o  the JSON written by {@link #to_json()}
     * @return the entry
     */
    public static Backup_Identity_Profile from_json(JsonObject o) {
        return Json_Codec.decode(Backup_Identity_Profile.class, o);
    }

    /**
     * Warm: a privileged profile, not invalidated, younger than the async window. It is served,
     * and refreshed in the background.
     *
     * @param now                 the current time (system milliseconds)
     * @param async_window        the async window, in milliseconds
     * @param store_invalidation  the time of the last global invalidation (system milliseconds)
     * @return true if the profile is warm
     */
    public boolean is_warm(long now, long async_window, long store_invalidation) {
        return is_valid(store_invalidation) && now - received_at < async_window && profile.is_privileged();
    }

    /**
     * Hot: not invalidated, and either younger than the risk window or final (revoked, expired,
     * unknown and similar outcomes, which do not change). It is served as is.
     *
     * @param now                 the current time (system milliseconds)
     * @param risk_window         the risk window, in milliseconds
     * @param store_invalidation  the time of the last global invalidation (system milliseconds)
     * @return true if the profile is hot
     */
    public boolean is_hot(long now, long risk_window, long store_invalidation) {
        if (profile.is_terminal()) return is_valid(store_invalidation);   // final: never refreshed async, kept until retention
        return is_valid(store_invalidation) && now - received_at < risk_window;
    }

    /**
     * Whether this profile may be served while the broker is unavailable: a privileged profile, not
     * invalidated, is served until the store drops it.
     *
     * @param store_invalidation  the time of the last global invalidation (system milliseconds)
     * @return true if the profile may be served during an outage
     */
    public boolean is_outage_fallback(long store_invalidation) {
        return is_valid(store_invalidation) && profile.is_privileged();
    }

    /** Not invalidated, neither on its own nor by a global invalidation. */
    private boolean is_valid(long store_invalidation) {
        return received_at > invalidated_at && received_at > store_invalidation;
    }
}
