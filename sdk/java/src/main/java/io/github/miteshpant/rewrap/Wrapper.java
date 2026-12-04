package io.github.miteshpant.rewrap;

/** Wraps a data key for one recipient. */
public interface Wrapper { Recipient wrap(byte[] dek); }
