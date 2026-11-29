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

import java.util.NoSuchElementException;

/**
 * The result of a call to identity +, as reported in every response. Each outcome has a short code
 * in three families:
 * <ul>
 * <li>{@code OK_}: the call succeeded;</li>
 * <li>{@code PB_}: the call succeeded, but the certificate has a problem (missing, expired, revoked,
 *     unknown...), which is a fact about the identity;</li>
 * <li>{@code ER_}: the call itself failed, for example because the request was invalid or this
 *     service's own certificate was not accepted.</li>
 * </ul>
 */
public enum Outcome {
    /** OK_0000: Acknowledged. */
    OK_0000_Acknowledged("OK_0000"),
    /** OK_0001: Subject anonymous certificate valid. */
    OK_0001_Subject_anonymous_certificate_valid("OK_0001"),
    /** OK_0002: Subject anonymous certificate valid and user uid associated. */
    OK_0002_Subject_anonymous_certificate_valid_and_user_uid_associated("OK_0002"),
    
    /** OK_0100: Subject user successfully associated to identity + identity. */
    OK_0100_Subject_user_successfully_associated_to_Identity_Plus_identity("OK_0100"),
    /** OK_0101: Subject user disassociated. */
    OK_0101_Subject_user_disassociated("OK_0101"),
    /** OK_0102: Subject user updated. */
    OK_0102_Subject_user_updated("OK_0102"),
    /** OK_0103: Identity + certificate found via legacy method. */
    OK_0103_Identity_Plus_certificate_found_via_legacy_method("OK_0103"),

    /** PB_0000: No identity + anonymous certificate. */
    PB_0000_No_Identity_Plus_anonymous_certificate("PB_0000"),
    /** PB_0001: No identity + certificate found via legacy method. */
    PB_0001_No_Identity_Plus_certificate_found_via_legacy_method("PB_0001"),
    /** PB_0002: Expired identity + anonymous certificate. */
    PB_0002_Expired_Identity_Plus_anonymous_certificate("PB_0002"),
    /** PB_0003: Identity + anonymous certificate needs validation. */
    PB_0003_Identity_Plus_anonymous_certificate_needs_validation("PB_0003"),

    /** PB_0004: Revoked identity + anonymous certificate. */
    PB_0004_Revoked_Identity_Plus_anonymous_certificate("PB_0004"),
    /** PB_0005: Intruder Certificate. */
    PB_0005_Intruder_Certificate("PB_0005"),
    /** PB_0006: Unknown identity + anonymous certificate. */
    PB_0006_Unknown_Identity_Plus_anonymous_certificate("PB_0006"),
    /** PB_0007: Crypto Failure package was tampered with. */
    PB_0007_Crypto_Failure_package_was_tempered_with("PB_0007"),
    /** PB_0008: Authorization Expired. */
    PB_0008_Authorization_Expired("PB_0008"),

    /** ER_0000: Undetermined error. */
    ER_0000_Undetermined_error("ER_0000"),
    /** ER_0001: Unknown request error. */
    ER_0001_Unknown_request_error("ER_0001"),
    /** ER_0002: No such operation for object. */
    ER_0002_No_such_operation_for_object("ER_0002"),
    /** ER_0003: Subject user name is already associated. */
    ER_0003_Subject_user_name_is_already_associated("ER_0003"),
    /** ER_0004: Subject user name is already associated to a different identity. */
    ER_0004_Subject_user_name_is_already_associated_to_a_different_identity("ER_0004"),
    /** ER_0005: Subject user name was never associated. */
    ER_0005_Subject_user_name_was_never_associated("ER_0005"),
    /** ER_0006: Return URL is too long. */
    ER_0006_Return_URL_is_too_long("ER_0006"),
    /** ER_0007: An intrusion was already reported on this certificate. */
    ER_0007_An_intrusion_was_already_reported_on_this_certificate("ER_0007"),
    /** ER_0008: Error Parsing Request. */
    ER_0008_Error_Parsing_Request("ER_0008"),
    /** ER_0009: Request Denied. */
    ER_0009_Request_Denied("ER_0009"),
    /** ER_0010: Insufficient Reference Information. */
    ER_0010_Insufficient_Reference_Information("ER_0010"),
    /** ER_0011: Incomplete Message Error. */
    ER_0011_Incomplete_Message_Error("ER_0011"),
    /** ER_0012: Expecting Service Agent. */
    ER_0012_Expecting_Service_Agent("ER_0012"),

    /** ER_1100: No identity + API certificate presented. */
    ER_1100_No_Identity_Plus_API_certificate_presented("ER_1100"),
    /** ER_1101: Unknown identity + API certificate. */
    ER_1101_Unknown_Identity_Plus_API_certificate("ER_1101"),
    /** ER_1102: Expired identity + API certificate. */
    ER_1102_Expired_Identity_Plus_API_certificate("ER_1102"),
    /** ER_1103: Revoked identity + API certificate. */
    ER_1103_Revoked_Identity_Plus_API_certificate("ER_1103"),
    /** ER_1104: Number of connectable identities exceeded. */
    ER_1104_Number_of_connectable_identities_exceeded("ER_1104"),
    /** ER_1105: Suspended identity + API certificate. */
    ER_1105_Suspended_Identity_Plus_API_certificate("ER_1105"),
    /** ER_1106: General identity + API Problem. */
    ER_1106_General_Identity_Plus_API_Problem("ER_1106");

    /** The short code, as sent by identity + (for example {@code OK_0001}). */
    public final String code;
    
    private Outcome(String code) {
        this.code = code;
    }
    
    /**
     * Finds an outcome by its short code.
     *
     * @param code  a short code, for example {@code PB_0004}
     * @return the outcome with that code
     * @throws NoSuchElementException if no outcome has that code
     */
    public static Outcome for_code(String code){
        for(Outcome ipr : values()) if(ipr.code.equals(code)) return ipr;
        throw new NoSuchElementException(code);
    }
    
    /**
     * Returns true for {@code ER_} outcomes: the call itself failed.
     *
     * @return true for {@code ER_} outcomes: the call itself failed
     */
    public boolean is_error(){
        return name().startsWith("ER_");
    }

    /**
     * Returns true for {@code OK_} outcomes: the call succeeded.
     *
     * @return true for {@code OK_} outcomes: the call succeeded
     */
    public boolean is_ok(){
        return code.startsWith("OK");
    }

    /**
     * Returns true for {@code PB_} outcomes: the call succeeded, but the certificate has a problem.
     *
     * @return true for {@code PB_} outcomes: the call succeeded, but the certificate has a problem
     */
    public boolean is_problem(){
        return code.startsWith("PB");
    }
}
