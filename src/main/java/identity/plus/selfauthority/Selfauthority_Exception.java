package identity.plus.selfauthority;

/**
 * A failed call to the selfauthority API: a transport error (status 0), a non-2xx status,
 * or an error reported in the response body.
 */
public class Selfauthority_Exception extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int status;
    private final String body;

    public Selfauthority_Exception(String message, int status, String body, Throwable cause) {
        super(message + (status > 0 ? " (HTTP " + status + ")" : ""), cause);
        this.status = status;
        this.body = body;
    }

    public Selfauthority_Exception(String message, int status, String body) {
        this(message, status, body, null);
    }

    /** HTTP status, or 0 if the call did not get a response. */
    public int status() { return status; }

    /** Response body, if any. */
    public String body() { return body; }
    
    @Override
    public String toString() {
        return status + " " + getMessage() + ": " + body;
    }
}
