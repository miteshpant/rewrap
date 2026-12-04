package io.github.miteshpant.rewrap;

/** One wrapped copy of the data key. */
public record Recipient(String type, String kid, byte[] enc, byte[] wrapped) {}
