package identity.plus.selfauthority.payloads;

import java.time.Duration;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.JsonObject;

public record Backup_Identity_Profile(Identity_Profile profile, long received_at, long invalidated_at, Duration retention) implements API_Object{

    public Backup_Identity_Profile invalidated(long now) {
        return new Backup_Identity_Profile(profile(), received_at(), now, retention);
    }
    
    public static Backup_Identity_Profile from_json(JsonObject o) { 
        return Json_Codec.decode(Backup_Identity_Profile.class, o); 
    }
    
    public boolean is_warm(long now, long async_window, long store_invalidation) {
        return received_at > invalidated_at && received_at > store_invalidation && now - received_at < async_window && profile.is_privileged();
    }
    
    public boolean is_hot(long now, long risk_window, long store_invalidation) {
        return received_at > invalidated_at && received_at > store_invalidation && now - received_at < risk_window || profile.is_terminal();
    }

    public boolean is_obsolete(long now) {
        return now - received_at > retention.toMillis();
    }
}
