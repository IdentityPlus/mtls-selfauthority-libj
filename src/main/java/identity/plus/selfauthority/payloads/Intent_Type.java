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

/**
 * What identity + should do for the user when they are redirected to it with an intent (see
 * {@link Intent_Reference}). Intents are used when the service cannot read the user's certificate
 * itself, so the user is redirected to identity +, which can.
 *
 * @since v2
 * @author Stefan Harsan Farr
 */
public enum Intent_Type {
    /** Validate the certificate and return: the service could read the certificate, but identity + reported that it needs validation. */
    validate, 

    /** Check whether the device has a certificate, typically because the service cannot read it itself. Nothing is done if there is none. */
    discover, 

    /** Have this device certified, connecting it or signing up for identity + if necessary, under the brand of the service. */
    enroll, 

    /** Have this device certified and bind the local user to it, connecting it or signing up for identity + if necessary, under the brand of the service. */
    bind,

    /** Have this device certified and bind the local user to it, connecting it or signing up for identity + if necessary, under the brand of the service. */
    assume_ownership,

    /** Establish a relationship with another person. */
    befriend,

    /** Establish a relationship with an organization. */
    contract;
}
