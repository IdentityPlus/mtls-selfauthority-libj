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
import java.io.OutputStream;
import java.io.Serializable;

import identity.plus.selfauthority.util.Json_Codec;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonWriter;

/**
 * A value exchanged with the identity + v2 REST API, or stored by this library: a record whose
 * components map one to one to JSON keys (see {@link Json_Codec} for the mapping rules).
 *
 * The default methods turn any such record into JSON; each record type provides its own static
 * {@code from_json} for the way back. Records are also {@link Serializable}; JSON is the format this
 * library uses for storage, because it is readable and the same across implementations.
 */
public interface API_Object extends Serializable {

    /**
     * The record as a JSON object, with the keys the v2 API uses; null components are left out.
     *
     * @return the JSON object
     */
    default JsonObject json_object() { 
        return Json_Codec.encode(this); 
    }

    /**
     * A builder pre-filled with {@link #json_object()}, to add or override keys.
     *
     * @return the builder
     */
    default JsonObjectBuilder json_build() { 
        return Json_Codec.JSON.createObjectBuilder(json_object()); 
    }

    /**
     * The record as compact JSON text.
     *
     * @return the JSON text
     */
    default String to_json() { 
        return json_object().toString(); 
    }

    /**
     * Writes the record as JSON to the stream. The stream is closed when done.
     *
     * @param os  where to write
     */
    default void to_json(OutputStream os) {
        try (JsonWriter writer = Json_Codec.JSON.createWriter(os)) { 
            writer.writeObject(json_object()); 
        }
    }
}