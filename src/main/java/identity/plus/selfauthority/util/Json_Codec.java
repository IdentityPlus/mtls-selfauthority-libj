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
package identity.plus.selfauthority.util;

import java.io.StringReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import identity.plus.selfauthority.payloads.Outcome;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.JsonValue.ValueType;
import jakarta.json.spi.JsonProvider;

/**
 * Maps records to and from the v2 REST JSON, by reflection over the record components:
 * <ul>
 * <li>keys are the component names, as declared (snake_case); there is no root wrapper;</li>
 * <li>only nulls are left out, so encoding round-trips exactly: {@code decode(encode(r))} equals {@code r};</li>
 * <li>unknown keys are ignored when decoding, so older clients keep working with newer servers;</li>
 * <li>supported component types: String, Long, BigInteger, BigDecimal, Boolean, Date (milliseconds),
 *     byte[] (base64), Duration (ISO-8601), enums (by name), List of String, Map of String to String,
 *     and nested records;</li>
 * <li>components must use boxed types, so that a missing key decodes as null, never as a silent 0.</li>
 * </ul>
 */
public final class Json_Codec {
    private Json_Codec() {}

    /**
     * The JSON-P provider, looked up once. Use it instead of the static {@code Json.create*} methods,
     * which look the provider up on every call and are many times slower.
     */
    public static final JsonProvider JSON = JsonProvider.provider();

    private record Property(String json_name, int slot, Method accessor, Class<?> type) {}
    private record Schema(Constructor<?> ctor, List<Property> properties, Map<String, Property> by_name) {}

    private static final ClassValue<Schema> SCHEMAS = new ClassValue<>() {
        @Override protected Schema computeValue(Class<?> type) {
            RecordComponent[] rc = type.getRecordComponents();
            if (rc == null) throw new IllegalArgumentException(type + " is not a record");

            Class<?>[] sig = new Class<?>[rc.length];
            List<Property> props = new ArrayList<>();
            Map<String, Property> by_name = new HashMap<>();

            for (int i = 0; i < rc.length; i++) {
                sig[i] = rc[i].getType();
                if (sig[i].isPrimitive())
                    throw new IllegalStateException(type.getSimpleName() + "." + rc[i].getName() + ": use boxed types");

                Property p = new Property(rc[i].getName(), i, rc[i].getAccessor(), sig[i]);
                props.add(p);
                by_name.put(p.json_name(), p);
            }

            try {
                return new Schema(type.getDeclaredConstructor(sig), List.copyOf(props), Map.copyOf(by_name));
            }
            catch (NoSuchMethodException e) { throw new IllegalStateException(e); }
        }
    };

    /**
     * Parses JSON text into a record.
     *
     * @param <T>   the record type
     * @param type  the record class
     * @param json  JSON text holding one object
     * @return the record
     * @throws IllegalArgumentException if a value cannot be mapped, or the record rejects it
     */
    public static <T extends Record> T parse(Class<T> type, String json) {
        try (JsonReader reader = JSON.createReader(new StringReader(json))) {
            return decode(type, reader.readObject());
        }
    }

    /**
     * Decodes a JSON object into a record, through its canonical constructor.
     *
     * @param <T>   the record type
     * @param type  the record class
     * @param json  the JSON object; unknown keys are ignored, missing keys decode as null
     * @return the record, built through its canonical constructor
     * @throws IllegalArgumentException if a value cannot be mapped, or the record rejects it
     */
    public static <T extends Record> T decode(Class<T> type, JsonObject json) {
        Schema s = SCHEMAS.get(type);
        Object[] args = new Object[s.ctor().getParameterCount()];

        json.forEach((key, value) -> {
            Property p = s.by_name().get(key);
            if (p != null) args[p.slot()] = read(p, value);   // unknown keys are ignored
        });

        try {
            return type.cast(s.ctor().newInstance(args));
        }
        catch (InvocationTargetException e) {
            throw new IllegalArgumentException("Invalid " + type.getSimpleName(), e.getCause());
        }
        catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Encodes a record as a JSON object.
     *
     * @param o  a record
     * @return the record as a JSON object; null components are left out
     * @throws IllegalArgumentException if {@code o} is not a record
     */
    public static JsonObject encode(Object o) {
        Schema s = SCHEMAS.get(o.getClass());
        JsonObjectBuilder b = JSON.createObjectBuilder();

        try {
            for (Property p : s.properties()) {
                Object v = p.accessor().invoke(o);
                if (v != null) b.add(p.json_name(), write(v));   // "", 0, false, [] and {} are kept
            }
        }
        catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }

        return b.build();
    }

    /** Converts one JSON value to the component's type. */
    private static Object read(Property p, JsonValue v) {
        if (v.getValueType() == ValueType.NULL) return null;
        Class<?> t = p.type();

        try {
            if (t == List.class) return v.asJsonArray().stream().map(Json_Codec::text).toList();
            if (t == Map.class) {
                Map<String, String> m = new TreeMap<>();
                v.asJsonObject().forEach((k, x) -> m.put(k, text(x)));
                return Collections.unmodifiableMap(m);
            }
            if (Record.class.isAssignableFrom(t)) return decode(t.asSubclass(Record.class), v.asJsonObject());

            String s = text(v);
            if (t == String.class)     return s;
            if (t == Long.class)       return Long.valueOf(s);
            if (t == BigInteger.class) return s.isEmpty() ? BigInteger.ZERO : new BigInteger(s);
            if (t == BigDecimal.class) return s.isEmpty() ? BigDecimal.ZERO : new BigDecimal(s);
            if (t == Boolean.class)    return Boolean.valueOf(s);
            if (t == Date.class)       return new Date(Long.parseLong(s));
            if (t == byte[].class)     return Base64.getDecoder().decode(s);
            if (t == Duration.class)   return Duration.parse(s);
            if (t.isEnum())            return enum_value(t, s);
        }
        catch (RuntimeException e) {
            throw new IllegalArgumentException("Cannot map '" + p.json_name() + "' = " + v, e);
        }

        throw new IllegalStateException("Unsupported type " + t + " for " + p.json_name());
    }

    /** Converts one component value to JSON. */
    private static JsonValue write(Object v) {
        if (v instanceof String s)     return JSON.createValue(s);
        if (v instanceof Long n)       return JSON.createValue(n);
        if (v instanceof BigInteger n) return JSON.createValue(n);
        if (v instanceof BigDecimal n) return JSON.createValue(n);
        if (v instanceof Boolean f)    return f ? JsonValue.TRUE : JsonValue.FALSE;
        if (v instanceof Date d)       return JSON.createValue(d.getTime());
        if (v instanceof byte[] b)     return JSON.createValue(Base64.getEncoder().encodeToString(b));
        if (v instanceof Enum<?> e)    return JSON.createValue(e.name());
        if (v instanceof Duration d)   return JSON.createValue(d.toString());   // ISO-8601, e.g. "PT48H"
        if (v instanceof Record r)     return encode(r);
        if (v instanceof List<?> l) {
            JsonArrayBuilder a = JSON.createArrayBuilder();
            l.forEach(x -> { if (x == null) a.addNull(); else a.add(String.valueOf(x)); });
            return a.build();
        }
        if (v instanceof Map<?, ?> m) {
            JsonObjectBuilder o = JSON.createObjectBuilder();
            m.forEach((k, x) -> { if (x != null) o.add(String.valueOf(k), String.valueOf(x)); });
            return o.build();
        }

        throw new IllegalStateException("Unsupported type: " + v.getClass());
    }

    /** A JSON value as text: strings unquoted, everything else as written. */
    private static String text(JsonValue v) {
        return switch (v.getValueType()) {
            case STRING -> ((JsonString) v).getString();
            case NULL   -> null;
            default     -> v.toString();   // numbers, true/false, nested values
        };
    }

    /** Enum constants by name, as Jackson writes them; Outcome also accepts its short code ("OK_0001"). */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Object enum_value(Class<?> t, String s) {
        try {
            return Enum.valueOf((Class) t, s);
        }
        catch (IllegalArgumentException not_a_name) {
            if (t == Outcome.class) return Outcome.for_code(s);
            throw not_a_name;
        }
    }
}