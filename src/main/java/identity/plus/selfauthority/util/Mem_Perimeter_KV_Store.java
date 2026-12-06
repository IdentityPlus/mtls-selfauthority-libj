/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority.util;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import identity.plus.selfauthority.Perimeter_KV_Store;

/**
 * An in-memory {@link Perimeter_KV_Store}, for single-worker setups and tests. Values are dropped after
 * their time to live, on access and on a sweep every {@value #SWEEP_EVERY} puts (request-driven, no
 * timers). With several workers, use a shared store instead, so that invalidations, revalidation
 * claims and intents are seen by all of them.
 */
public class Mem_Perimeter_KV_Store extends Perimeter_KV_Store {
    private static final int SWEEP_EVERY = 1024;   // puts between full sweeps

    private record Ephemeral_String(String value, long stored_at, Duration ttl) {
        boolean is_obsolete(long now) {
            return now - stored_at > ttl.toMillis();
        }
    }

    private final ConcurrentHashMap<String, Ephemeral_String> mem_store = new ConcurrentHashMap<>();
    private final AtomicInteger puts = new AtomicInteger();

    /**
     * An empty in-memory store with the given cache windows.
     *
     * @param risk_window   how long a cached profile is served without asking identity + again
     * @param async_window  up to which age a privileged profile is served while refreshed in the background
     * @param retention     how long privileged and final profiles are kept
     * @see Perimeter_KV_Store#Perimeter_KV_Store(Duration, Duration, Duration)
     */
    public Mem_Perimeter_KV_Store(Duration risk_window, Duration async_window, Duration retention) {
        super(risk_window, async_window, retention);
    }

    /** {@inheritDoc} An expired value is removed when it is read. */
    @Override
    public String get(String key) {
        Ephemeral_String e = mem_store.get(key);

        if (e != null && e.is_obsolete(System.currentTimeMillis())) {
            mem_store.remove(key, e);   // only if not replaced meanwhile
            return null;
        }

        return e != null ? e.value() : null;
    }

    /** {@inheritDoc} */
    @Override
    public String consume(String key) {
        Ephemeral_String e = mem_store.remove(key);
        return e != null && !e.is_obsolete(System.currentTimeMillis()) ? e.value() : null;
    }

    /** {@inheritDoc} */
    @Override
    public void put(String key, String value, Duration ttl) {
        long now = System.currentTimeMillis();
        mem_store.put(key, new Ephemeral_String(value, now, ttl));
        sweep(now);
    }

    /** {@inheritDoc} */
    @Override
    public boolean put_if_absent(String key, String value, Duration ttl) {
        long now = System.currentTimeMillis();
        Ephemeral_String fresh = new Ephemeral_String(value, now, ttl);

        // atomic per key: an expired entry counts as absent
        boolean stored = mem_store.compute(key, (k, old) -> old == null || old.is_obsolete(now) ? fresh : old) == fresh;
        if (stored) sweep(now);
        return stored;
    }

    /** Every {@value #SWEEP_EVERY} writes, removes all expired values, including keys that are never read again. */
    private void sweep(long now) {
        if (puts.incrementAndGet() % SWEEP_EVERY == 0) {
            mem_store.values().removeIf(e -> e.is_obsolete(now));   // keys never read again
        }
    }
}
