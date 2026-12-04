package io.github.miteshpant.rewrap;

import java.util.List;
import java.util.Map;

/** The authenticated, unencrypted RWP header. */
public record Header(int version, String policy, String aead, int chunk, byte[] salt, String created,
                     List<Recipient> recipients, Map<String, String> meta) {}
