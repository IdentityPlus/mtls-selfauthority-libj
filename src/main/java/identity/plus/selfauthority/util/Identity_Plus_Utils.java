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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Random;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

import identity.plus.selfauthority.Selfauthority_Exception;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
/**
 * General helpers used across the library: URL path segments, JSON parsing, hashing, random values
 * and certificate name fields.
 *
 * The symmetric, asymmetric and hybrid encryption helpers are kept for compatibility with earlier
 * versions and are not used by the library itself. They use AES-CBC without integrity protection and
 * RSA with the provider's default padding: do not use them for new code.
 *
 * @author Stefan Harsan Farr
 */
public class Identity_Plus_Utils {

    /** The alias under which earlier versions stored the API client certificate in a key store. */
    public static final String API_CERT_ALIAS = "identity +";
    
    /** The organizational unit of identity + anonymous certificates. */
    protected static final String ANONYMOUS_CLIENTS_TYPE = "Identity +  Anonymous Certificates";
    
    /** The random generator behind every random value here: a SecureRandom. */
    private static Random RANDOM = new SecureRandom();
    
    /** The character pools random texts are drawn from. */
    private static final String RANDOM_LETTER_POOL = "ABCDEFGHJKLMNOPQRSTUVXYZabcdefghijkmnopqrstuvxyz";
    private static final String RANDOM_TEXT_POOL = "0123456789ABCDEFGHJKLMNOPQRSTUVXYZabcdefghijkmnopqrstuvxyz~!@#$%^&*()_+=[]{}<>?";
    private static final String RANDOM_NUM_POOL = "0123456789";
    private static final String LC_LETTERS_POOL = "abcdefghijklmnopqrstuvwxzy";
    
    /**
     * Extracts one field from a distinguished name.
     *
     * @param principal  the name, for example a certificate's subject
     * @param field      the field type: CN, C, O, OU, ST and so on (case insensitive)
     * @return the field's value, or null if the name has no such field
     */
    public static String extract_dn_field(X500Principal principal, String field){
            try{
                    for(Rdn rdn: new LdapName(principal.getName()).getRdns()){
                            if(rdn.getType().equalsIgnoreCase(field)) return rdn.getValue().toString();
                    }

                    return null;
            }
            catch(InvalidNameException e){
                    // this should not happen because the name has already been checked, coming from the X500Principal Object
                    throw new RuntimeException(e);
            }
    }

    /**
     * Returns a copy of {@code len} bytes of {@code src}, from {@code pos}.
     *
     * @param src  the array
     * @param pos  where the section starts
     * @param len  the section's length
     * @return a copy of {@code len} bytes of {@code src}, from {@code pos}
     */
    public static byte[] section(byte[] src, int pos, int len){
            byte[] result = new byte[len];
            System.arraycopy(src, pos, result, 0, len);
            return result;
    }
    
    /**
     * Returns the arrays concatenated, in order.
     *
     * @param byte_arrays  the arrays
     * @return the arrays concatenated, in order
     */
    public static byte[] chain(byte[] ... byte_arrays){
            int len = 0;
            for(byte[] array : byte_arrays) len += array.length;
            byte[] ans = new byte[len];
            
            int pos = 0;
            for(byte[] array : byte_arrays){
                    System.arraycopy(array, 0, ans, pos, array.length);
                    pos += array.length;
            }
            
            return ans;
    }

    /**
     * Returns a random text of lowercase letters.
     *
     * @param length  the number of characters
     * @return a random text of lowercase letters
     */
    public static String random_reference(int length){
        StringBuilder p = new StringBuilder();
        for(int i = 0; i < length; ++i) p.append(LC_LETTERS_POOL.charAt(RANDOM.nextInt(LC_LETTERS_POOL.length())));
        return p.toString();
    }

    /**
     * Returns {@code len} random bytes, base64url encoded without padding.
     *
     * @param len  the number of random bytes
     * @return {@code len} random bytes, base64url encoded without padding
     */
    public static String random_token(int len) {
        final byte[] bytes = new byte[len];
        RANDOM.nextBytes(bytes);
        return b64u(bytes);
    }

    /**
     * Returns {@code len} random bytes.
     *
     * @param len  the number of bytes
     * @return {@code len} random bytes
     */
    public static byte[] random_bytes(int len) {
        byte[] raw = new byte[len];
        RANDOM.nextBytes(raw);
        return raw;
    }
    
    /**
     * Returns the bytes base64url encoded, without padding.
     *
     * @param bytes  the bytes
     * @return the bytes base64url encoded, without padding
     */
    public static String b64u(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    
    /**
     * Returns the SHA-256 digest of the data.
     *
     * @param data  the data
     * @return the SHA-256 digest of the data
     */
    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Legacy: not used by the library.
     *
     * @return a random 256-bit AES key
     * @throws NoSuchAlgorithmException if AES is not available
     */
    public static SecretKey random_symmetric_key() throws NoSuchAlgorithmException{
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256);
            return keyGen.generateKey();
    }
    
    /**
     * Legacy: not used by the library.
     *
     * @param encoded  the raw key bytes
     * @return the bytes as an AES key
     */
    public static SecretKey bytes_to_key(byte[] encoded){
            return new SecretKeySpec(encoded, "AES");
    }

    /**
     * Legacy: AES-CBC with a random IV, without integrity protection; not used by the library.
     *
     * @param clear_text     the data to encrypt
     * @param symmetric_key  the AES key
     * @return the IV followed by the encrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
      * @throws InvalidAlgorithmParameterException if the IV is not valid
     */
    public static byte[] encrypt(byte[] clear_text, SecretKey symmetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException{
            byte[] iv = new byte[16]; RANDOM.nextBytes(iv);
            
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
            cipher.init(Cipher.ENCRYPT_MODE, symmetric_key, new IvParameterSpec(iv));
            
            byte[] encrypted_data = cipher.doFinal(clear_text);
            
            return chain(iv, encrypted_data);
    }
    
    /**
     * Legacy: the reverse of {@link #encrypt(byte[], SecretKey)}; not used by the library.
     *
     * @param crypto_text    the IV followed by the encrypted data
     * @param symmetric_key  the AES key
     * @return the decrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
      * @throws InvalidAlgorithmParameterException if the IV is not valid
     */
    public static byte[] decrypt(byte[] crypto_text, SecretKey symmetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException{
            byte[] iv = section(crypto_text, 0, 16);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
            cipher.init(Cipher.DECRYPT_MODE, symmetric_key, new IvParameterSpec(iv));
            
            byte[] decrypted_data = cipher.doFinal(section(crypto_text, 16, crypto_text.length -16));
            
            return decrypted_data;
    }

    /**
     * Legacy: encrypts the data with a random AES key, and that key with the asymmetric key; not used by the library.
     *
     * @param clear_text     the data to encrypt
     * @param asymetric_key  the RSA key that encrypts the AES key
     * @return the length of the encrypted key (4 bytes), the encrypted key, then the encrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
      * @throws InvalidAlgorithmParameterException if the IV is not valid
     */
    public static byte[] hybrid_encrypt(byte[] clear_text, Key asymetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException{
            SecretKey symmetric_key = random_symmetric_key();
            byte[] iv = new byte[16]; RANDOM.nextBytes(iv);
            
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
            cipher.init(Cipher.ENCRYPT_MODE, symmetric_key, new IvParameterSpec(iv));
            
            byte[] encrypted_data = cipher.doFinal(clear_text);
            byte[] symmetric_key_data = symmetric_key.getEncoded();
            byte[] key_data = encrypt(chain(symmetric_key_data, iv), asymetric_key);
            byte[] result = chain(new byte[]{(byte) ((key_data.length >> 24) & 0xFF), (byte) ((key_data.length >> 16) & 0xFF), (byte) ((key_data.length >> 8) & 0xFF), (byte) (key_data.length & 0xFF)}, key_data, encrypted_data);
            
            return result;
    }
    
    /**
     * Legacy: the reverse of {@link #hybrid_encrypt(byte[], Key)}; not used by the library.
     *
     * @param crypto_text    the output of hybrid_encrypt
     * @param asymetric_key  the RSA key opposite to the one used to encrypt
     * @return the decrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
      * @throws InvalidAlgorithmParameterException if the IV is not valid
     */
    public static byte[] hybrid_decrypt(byte[] crypto_text, Key asymetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException{
            int len = ((crypto_text[0] & 0xFF) << 24) | ((crypto_text[1] & 0xFF) << 16) | ((crypto_text[2] & 0xFF) << 8) | (crypto_text[3] & 0xFF);
            byte[] key_data = section(crypto_text, 4, len);
            byte[] decrypted_key_data = decrypt(key_data, asymetric_key);
            byte[] symmetric_key_data = section(decrypted_key_data, 0, 32);
            byte[] iv = section(decrypted_key_data, 32, 16);
            
            SecretKey symmetric_key = new SecretKeySpec(symmetric_key_data, "AES");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
            cipher.init(Cipher.DECRYPT_MODE, symmetric_key, new IvParameterSpec(iv));
            
            byte[] decrypted_data = cipher.doFinal(section(crypto_text, 4 + len, crypto_text.length -4 -len));
            
            return decrypted_data;
    }

    /**
     * Legacy: RSA encryption with the provider's default padding; not used by the library.
     *
     * @param clear_text     the data to encrypt (small: at most the key size minus the padding)
     * @param asymetric_key  either the public or the private key of an RSA pair
     * @return the encrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
     */
    public static byte[] encrypt(byte[] clear_text, Key asymetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException{
            byte[] cipher_text = null;
            
            final Cipher cipher = Cipher.getInstance("RSA");
            cipher.init(Cipher.ENCRYPT_MODE, asymetric_key);
            cipher_text = cipher.doFinal(clear_text);
            
            return cipher_text;
    }
    
    /**
     * Legacy: the reverse of {@link #encrypt(byte[], Key)}; not used by the library.
     *
     * @param cipher_text             the encrypted data
     * @param opposite_asymetric_key  the key opposite to the one used to encrypt
     * @return the decrypted data
      * @throws InvalidKeyException if the key cannot be used
      * @throws NoSuchAlgorithmException if the algorithm is not available
      * @throws NoSuchPaddingException if the padding is not available
      * @throws IllegalBlockSizeException if the data has the wrong size
      * @throws BadPaddingException if the data is corrupt, or the wrong key was used
     */
    public static byte[] decrypt(byte[] cipher_text, Key opposite_asymetric_key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException{
            byte[] clear_text = null;

            final Cipher cipher = Cipher.getInstance("RSA");
            cipher.init(Cipher.DECRYPT_MODE, opposite_asymetric_key);
            clear_text = cipher.doFinal(cipher_text);

            return clear_text;
    }

    /**
     * Returns the identity + anonymous ID it carries: its subject's common name.
     *
     * @param cert  an identity + certificate
     * @return the identity + anonymous ID it carries: its subject's common name
     */
    public static String extract_identity_plus_anonymous_id(X509Certificate cert){
//                String organizational_unit = Identity_Plus_Utils.extract_dn_field(cert.getSubjectX500Principal(), "OU");
//                if(!ANONYMOUS_CLIENTS_TYPE.equals(organizational_unit)) return null;
    
            // if all passed, the common name is the anonymous id
            String common_name = Identity_Plus_Utils.extract_dn_field(cert.getSubjectX500Principal(), "CN");
            return common_name;
    }

    /**
     * Returns a random text of letters, digits and punctuation.
     *
     * @param length  the number of characters
     * @return a random text of letters, digits and punctuation
     */
    public static String random_text(int length){
            StringBuilder p = new StringBuilder();
            for(int i = 0; i < length; ++i) p.append(RANDOM_TEXT_POOL.charAt(RANDOM.nextInt(RANDOM_TEXT_POOL.length())));
            return p.toString();
    }

    /**
     * Returns a random text of letters.
     *
     * @param length  the number of characters
     * @return a random text of letters
     */
    public static String random_letters(int length){
            StringBuilder p = new StringBuilder();
            for(int i = 0; i < length; ++i) p.append(RANDOM_LETTER_POOL.charAt(RANDOM.nextInt(RANDOM_LETTER_POOL.length())));
            return p.toString();
    }

    /**
     * Returns a random text of digits.
     *
     * @param length  the number of digits
     * @return a random text of digits
     */
    public static String random_numbers(int length){
            StringBuilder p = new StringBuilder();
            for(int i = 0; i < length; ++i) p.append(RANDOM_NUM_POOL.charAt(RANDOM.nextInt(RANDOM_NUM_POOL.length())));
            return p.toString();
    }

    /**
     * Returns the SHA-512 digest of the data.
     *
     * @param data  the data
     * @return the SHA-512 digest of the data
     */
    public static byte[] compute_sha_512(byte[] data){
        try{
                MessageDigest md = MessageDigest.getInstance("SHA-512");
                byte[] hash = md.digest(data);
                return hash;
        }
        catch(Exception e) {
                throw new RuntimeException("Unable to compute 512 SHA", e);
        }
    }

    /**
     * Encodes a value for use as one URL path segment: agent names may contain spaces and other
     * reserved characters.
     *
     * @param s  the value
     * @return the value, percent-encoded (spaces as {@code %20})
     */
    public static String segment(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /**
     * Returns the body parsed as a JSON object.
     *
     * @param body  a response body
     * @return the body parsed as a JSON object
     * @throws Selfauthority_Exception if the body is not a JSON object
     */
    public static JsonObject json(String body) {
        try (JsonReader reader = Json_Codec.JSON.createReader(new StringReader(body))) {
            return reader.readObject();
        } 
        catch (RuntimeException e) {
            throw new Selfauthority_Exception("Response is not a JSON object", 200, body, e);
        }
    }
    
                
}
