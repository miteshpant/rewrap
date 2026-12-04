package io.github.miteshpant.rewrap;

/** Errors raised by the RWP format. */
public class RwpException extends RuntimeException {
    public RwpException(String m) { super(m); }

    public static class NotRwp extends RwpException { public NotRwp(String m) { super(m); } }
    public static class NoIdentity extends RwpException { public NoIdentity(String m) { super(m); } }
    public static class HeaderMac extends RwpException { public HeaderMac(String m) { super(m); } }
    public static class Payload extends RwpException { public Payload(String m) { super(m); } }
}
