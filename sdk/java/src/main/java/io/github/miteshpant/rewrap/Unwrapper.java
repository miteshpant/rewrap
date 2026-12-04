package io.github.miteshpant.rewrap;

/** Recovers a data key; returns null when the recipient belongs to another key. */
public interface Unwrapper { byte[] unwrap(Recipient r); }
