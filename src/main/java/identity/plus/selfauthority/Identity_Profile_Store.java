package identity.plus.selfauthority;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import identity.plus.selfauthority.payloads.Backup_Identity_Profile;
import identity.plus.selfauthority.payloads.Identity_Profile;

public abstract class Identity_Profile_Store {

    public final Duration risk_window;
    public final Duration async_window;
    public final Duration retention;
    private long local_invalidation_time = 0;
    protected final Set<String> local_validation_queue;
    
    public Identity_Profile_Store(Duration risk_window, Duration async_window, Duration retention) {
        this.risk_window = risk_window;
        this.async_window = async_window;
        this.retention = retention;
        this.local_validation_queue = ConcurrentHashMap.newKeySet();
    }
    
    public final void put(String reference, Identity_Profile profile, long now) {
        if(profile.is_cachable()) {
            Duration ttl = profile.is_privileged() || profile.is_terminal() ? retention : risk_window;
            this.put(reference, new Backup_Identity_Profile(profile, now, 0, ttl));
        }
    }

    public final void invalidate(String reference, long now) {
        Backup_Identity_Profile record = get(reference);
        if(record != null) put(reference, record.invalidated(now));
    }
    
    /**
     * If you are in a multi-worker scenario, please makes sure
     * the time of validation is synchronized between the workers,
     * just as the identity records 
     * @return System milliseconds at the time of last invalidation
     */
    public void invalidate(long now) {
        local_invalidation_time = now;
    }
    
    public long last_invalidation() {
        return local_invalidation_time;
    }
    
    /**
     * Queuing certificates when validating asynchronously prevents accidental
     * duplicate validation requests - example, a second request arrive from the  
     * user before the previous async validation concluded.
     * 
     * This synchronization eliminates only local (per worker/instance) duplications.
     * It does not automatically synchronizes the lock across multiple workers in
     * case of a multi-worker cache (ex: Redis).
     * 
     * This is not strictly a problem, double validation does not result in a corrupt 
     * state, a second validation simply overwrites the local cache a few milliseconds 
     * later, but if you want to be pedantic about efficiency / load / traffic
     * these three methods can be overridden to enable synchronized revalidation jobs.
     * 
     * For example, in Redis, you can add empty reference keys (idp:revalidation/reference -> "") 
     * with one minute ttl. This is only necessary to clear crashed workers, otherwise the references
     * are removed even in case of failed validations.
     * 
     * @param reference
     * Claims the reference for revalidation; false if it is already being revalidated. 
     **/
    public boolean try_queue_for_validation(String reference) {
        return local_validation_queue.add(reference);   // atomic: true only for the first caller
    }    
    
    public boolean is_queued(String reference) {
        return local_validation_queue.contains(reference);
    }
    
    public void done_validating(String reference) {
        local_validation_queue.remove(reference);
    }
    
    /**
     * Override to store the 
     * @param reference
     * @param profile_backup
     */
    protected abstract void put(String reference, Backup_Identity_Profile profile_backup);
    public abstract Backup_Identity_Profile get(String reference);
}
