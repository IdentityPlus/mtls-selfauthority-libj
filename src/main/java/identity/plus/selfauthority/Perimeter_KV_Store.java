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
package identity.plus.selfauthority;

import java.time.Duration;
import java.time.temporal.ChronoUnit;

import identity.plus.selfauthority.payloads.Backup_Identity_Profile;
import identity.plus.selfauthority.payloads.Identity_Profile;
import identity.plus.selfauthority.util.Identity_Plus_Utils;

/**
 * Key-value storage behind {@link identity.plus.Perimeter}: cached identity profiles, invalidations,
 * revalidation claims and pending intents.
 *
 * Implementations only store strings: everything identity + specific (what is cached, for how long,
 * invalidation, deduplication of refreshes, intent binding) is done here. Implement the four
 * primitives below, each with a time to live; {@link identity.plus.selfauthority.util.Mem_Perimeter_KV_Store}
 * keeps them in memory for single-worker setups.
 *
 * In multi-worker setups the store is the single source of truth: back it with something shared
 * (for example Redis), so that invalidations, claims and intents are seen by every worker.
 *
 * Keys are prefixed with {@code idp:}.
 */
public abstract class Perimeter_KV_Store {

    private static final String INVALIDATION_KEY = "idp:store-invalidation";
    private static final Duration CLAIM_TTL = Duration.of(2, ChronoUnit.MINUTES);   // longer than the 40 s HTTP timeout

    /** How long a cached profile is served without asking identity + again. */
    public final Duration risk_window;

    /** Up to this age, a privileged profile is served from cache while it is refreshed in the background. */
    public final Duration async_window;

    /** How long privileged and final (revoked, expired, unknown...) profiles are kept, and served during an outage. */
    public final Duration retention;

    /**
     * A store with the given cache windows.
     *
     * @param risk_window   how long a cached profile is served without asking identity + again (for example 5 minutes)
     * @param async_window  up to which age a privileged profile is served while refreshed in the background (for example 2 hours)
     * @param retention     how long privileged and final profiles are kept (for example 48 hours)
     */
    public Perimeter_KV_Store(Duration risk_window, Duration async_window, Duration retention) {
        this.risk_window = risk_window;
        this.async_window = async_window;
        this.retention = retention;
    }

    // ------------------------------------------------------------------ to implement

    /**
     * Stores the value under the key, replacing any previous one. The store must drop it once
     * {@code ttl} has passed (Redis: {@code SET key value PX ttl}).
     *
     * @param key    the key, prefixed with {@code idp:} or a certificate serial number
     * @param value  the value
     * @param ttl    how long to keep it
     */
    public abstract void put(String key, String value, Duration ttl);

    /**
     * Returns the value under the key, or null if there is none or it expired.
     *
     * @param key  the key
     * @return the value under the key, or null if there is none or it expired
     */
    public abstract String get(String key);

    /**
     * Removes the value under the key and returns it. Must be atomic (Redis: {@code GETDEL}): when two
     * workers consume the same key, only one may get the value. Used for single-use intents and to
     * release revalidation claims.
     *
     * @param key  the key
     * @return the value that was under the key, or null if there was none or it expired
     */
    public abstract String consume(String key);

    /**
     * Stores the value only if the key is absent or expired. Must be atomic
     * (Redis: {@code SET key value NX PX ttl}): when two workers try at once, only one may succeed.
     *
     * @param key    the key
     * @param value  the value
     * @param ttl    how long to keep it
     * @return true if the value was stored, false if the key was already taken
     */
    public abstract boolean put_if_absent(String key, String value, Duration ttl);

    // ------------------------------------------------------------------ profiles

    /**
     * Caches the profile if it is cachable (OK and problem outcomes, not errors): privileged and
     * final profiles for {@link #retention}, the others for {@link #risk_window}.
     *
     * @param reference    the certificate serial number the profile belongs to
     * @param profile      the profile received from identity +
     * @param received_at  when the fetch started (system milliseconds)
     */
    public final void put(String reference, Identity_Profile profile, long received_at) {
        if (profile.is_cachable()) put(reference, new Backup_Identity_Profile(profile, received_at, 0L).to_json(), ttl(profile));
    }

    /**
     * Reads the cached profile of a certificate.
     *
     * @param reference  the certificate serial number
     * @return the cached profile, or null if there is none
     */
    public final Backup_Identity_Profile get_profile(String reference) {
        String record = get(reference);
        return record != null ? Backup_Identity_Profile.from_json(Identity_Plus_Utils.json(record)) : null;
    }

    /**
     * Invalidates the cached profile of one certificate, if there is one: it will be fetched again
     * on its next use.
     *
     * @param reference  the certificate serial number
     * @param now        the time of the invalidation (system milliseconds)
     */
    public final void invalidate(String reference, long now) {
        Backup_Identity_Profile bip = get_profile(reference);
        if (bip != null) put(reference, bip.invalidated(now).to_json(), ttl(bip.profile()));
    }

    /**
     * Invalidates every profile received before {@code now}, on every worker sharing the store.
     *
     * @param now  the time of the invalidation (system milliseconds)
     */
    public final void invalidate(long now) {
        put(INVALIDATION_KEY, Long.toString(now), Duration.of(36500, ChronoUnit.DAYS));
    }

    /**
     * Returns the time of the last global invalidation (system milliseconds), or 0 if there was none.
     *
     * @return the time of the last global invalidation (system milliseconds), or 0 if there was none
     */
    public final long last_invalidation() {
        String gi = get(INVALIDATION_KEY);
        return gi != null ? Long.parseLong(gi) : 0;
    }

    // ------------------------------------------------------------------ revalidation claims

    /**
     * Claims the reference for an asynchronous revalidation, so a profile is refreshed once even when
     * several requests (or workers) find it warm at the same time. A claim expires on its own after
     * two minutes, so a worker that crashes mid-refresh does not block the profile.
     *
     * @param reference  the certificate serial number
     * @return true for the caller that got the claim, false if the reference is already being revalidated
     */
    public final boolean try_queue_for_validation(String reference) {
        return put_if_absent("idp:revalidation/" + reference, "", CLAIM_TTL);   // expires on its own if the worker crashes
    }

    /**
     * Releases the claim taken by {@link #try_queue_for_validation(String)}; called whether the
     * revalidation succeeded or not.
     *
     * @param reference  the certificate serial number
     */
    public final void done_validating(String reference) {
        consume("idp:revalidation/" + reference);
    }

    private Duration ttl(Identity_Profile profile) {
        return profile.is_privileged() || profile.is_terminal() ? retention : risk_window;
    }
}
