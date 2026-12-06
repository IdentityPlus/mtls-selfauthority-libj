/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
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