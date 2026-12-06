/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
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
