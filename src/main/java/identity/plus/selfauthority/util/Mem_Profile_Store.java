package identity.plus.selfauthority.util;

import java.time.Duration;
import java.util.TreeMap;

import identity.plus.selfauthority.Identity_Profile_Store;
import identity.plus.selfauthority.payloads.Backup_Identity_Profile;

public class Mem_Profile_Store extends Identity_Profile_Store{
    private final TreeMap<String, Backup_Identity_Profile> mem_store;
    
    public Mem_Profile_Store(Duration risk_window, Duration async_window, Duration retention) {
        super(risk_window, async_window, retention);
        mem_store = new TreeMap<>();
    }
    
    @Override
    public Backup_Identity_Profile get(String reference) {
        return mem_store.get(reference);
    }
    
    @Override
    public void put(String reference, Backup_Identity_Profile profile_backup) {
        mem_store.put(reference, profile_backup);
    }    
}
