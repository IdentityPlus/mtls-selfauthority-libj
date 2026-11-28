package identity.plus.selfauthority.payloads;
import java.io.OutputStream;
import java.io.Serializable;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonWriter;

public interface API_Object extends Serializable {

    /** The object's fields as JSON, exactly as the v2 API sends them. */
    default JsonObject json_object() { 
        return Json_Codec.encode(this); 
    }

    default JsonObjectBuilder json_build() { 
        return Json.createObjectBuilder(json_object()); 
    }

    default String to_json() { 
        return json_object().toString(); 
    }

    default void to_json(OutputStream os) {
        try (JsonWriter writer = Json.createWriter(os)) { 
            writer.writeObject(json_object()); 
        }
    }
}