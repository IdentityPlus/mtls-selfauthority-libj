package identity.plus.selfauthority.util;

import java.io.StringReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import identity.plus.selfauthority.payloads.Outcome;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.JsonValue.ValueType;

/**
 * Maps records to and from the v2 REST JSON: field names as declared (snake_case), no root wrapper.
 * Encoding round-trips exactly: only nulls are left out, so decode(encode(r)) equals r.
 * Unknown keys are ignored when decoding, so older clients keep working with newer servers.
 */
public final class Json_Codec {
    private Json_Codec() {}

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

    public static <T extends Record> T parse(Class<T> type, String json) {
        try (JsonReader reader = Json.createReader(new StringReader(json))) {
            return decode(type, reader.readObject());
        }
    }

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

    public static JsonObject encode(Object o) {
        Schema s = SCHEMAS.get(o.getClass());
        JsonObjectBuilder b = Json.createObjectBuilder();

        try {
            for (Property p : s.properties()) {
                Object v = p.accessor().invoke(o);
                if (v != null) b.add(p.json_name(), write(v));   // "", 0, false, [] and {} are kept
            }
        }
        catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }

        return b.build();
    }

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

            String s = text(v);
            if (t == String.class)     return s;
            if (t == BigInteger.class) return s.isEmpty() ? BigInteger.ZERO : new BigInteger(s);
            if (t == BigDecimal.class) return s.isEmpty() ? BigDecimal.ZERO : new BigDecimal(s);
            if (t == Boolean.class)    return Boolean.valueOf(s);
            if (t == Date.class)       return new Date(Long.parseLong(s));
            if (t == byte[].class)     return Base64.getDecoder().decode(s);
            if (t.isEnum())            return enum_value(t, s);
        }
        catch (RuntimeException e) {
            throw new IllegalArgumentException("Cannot map '" + p.json_name() + "' = " + v, e);
        }

        throw new IllegalStateException("Unsupported type " + t + " for " + p.json_name());
    }

    private static JsonValue write(Object v) {
        if (v instanceof String s)     return Json.createValue(s);
        if (v instanceof BigInteger n) return Json.createValue(n);
        if (v instanceof BigDecimal n) return Json.createValue(n);
        if (v instanceof Boolean f)    return f ? JsonValue.TRUE : JsonValue.FALSE;
        if (v instanceof Date d)       return Json.createValue(d.getTime());
        if (v instanceof byte[] b)     return Json.createValue(Base64.getEncoder().encodeToString(b));
        if (v instanceof Enum<?> e)    return Json.createValue(e.name());
        if (v instanceof List<?> l) {
            JsonArrayBuilder a = Json.createArrayBuilder();
            l.forEach(x -> { if (x == null) a.addNull(); else a.add(String.valueOf(x)); });
            return a.build();
        }
        if (v instanceof Map<?, ?> m) {
            JsonObjectBuilder o = Json.createObjectBuilder();
            m.forEach((k, x) -> { if (x != null) o.add(String.valueOf(k), String.valueOf(x)); });
            return o.build();
        }

        throw new IllegalStateException("Unsupported type: " + v.getClass());
    }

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