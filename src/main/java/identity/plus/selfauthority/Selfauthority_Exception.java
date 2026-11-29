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
package identity.plus.selfauthority;

/**
 * A failed call to identity +: a transport error, where no response was received (status 0), an
 * error status, an unreadable response, or an error reported in the response body.
 *
 * {@link #status()} lets callers tell these apart; for example {@link identity.plus.Perimeter} treats
 * status 0 and 5xx as an outage of the broker. Profile responses are never attached as
 * {@link #body()}, since they may carry secret values.
 */
public class Selfauthority_Exception extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The HTTP status, or 0 if no response was received. */
    private final int status;

    /** The response body, if it was safe to keep; null otherwise. */
    private final String body;

    /**
     * A failed call, with its cause.
     *
     * @param message  what failed; the HTTP status is appended when there is one
     * @param status   the HTTP status, or 0 if no response was received
     * @param body     the response body, if it is safe to keep; null otherwise
     * @param cause    the underlying exception, if any
     */
    public Selfauthority_Exception(String message, int status, String body, Throwable cause) {
        super(message + (status > 0 ? " (HTTP " + status + ")" : ""), cause);
        this.status = status;
        this.body = body;
    }

    /**
     * As {@link #Selfauthority_Exception(String, int, String, Throwable)}, without a cause.
     *
     * @param message  what failed; the HTTP status is appended when there is one
     * @param status   the HTTP status, or 0 if no response was received
     * @param body     the response body, if it is safe to keep; null otherwise
     */
    public Selfauthority_Exception(String message, int status, String body) {
        this(message, status, body, null);
    }

    /**
     * The HTTP status of the failed call.
     *
     * @return the status, or 0 if the call did not get a response
     */
    public int status() { return status; }

    /**
     * The response body of the failed call, if it was safe to keep.
     *
     * @return the body, or null
     */
    public String body() { return body; }
    
    /** Status, message and body; note that the body, when present, is included. */
    @Override
    public String toString() {
        return status + " " + getMessage() + ": " + body;
    }
}
