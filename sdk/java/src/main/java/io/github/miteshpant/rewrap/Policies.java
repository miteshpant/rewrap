package io.github.miteshpant.rewrap;

import java.util.Map;

/** Named policies (mirrors pkg/policy in Go). */
public final class Policies {
    private Policies() {}

    public record Policy(String name, String kem, int secrecyYears, boolean deprecated) {}

    public record Compliance(boolean ok, String reason) {}

    public static final Map<String, Policy> BUILTIN = Map.of(
            "pq-hybrid", new Policy("pq-hybrid", "X25519MLKEM768", 10, false),
            "pq-hybrid-25y", new Policy("pq-hybrid-25y", "X25519MLKEM768", 25, false),
            "legacy-x25519", new Policy("legacy-x25519", "X25519", 1, true));

    public static final String DEFAULT = "pq-hybrid";

    /** A file complies when it is labelled with the policy and every recipient uses its KEM. */
    public static Compliance compliant(Header h, String target) {
        Policy p = BUILTIN.get(target);
        if (p == null) return new Compliance(false, "unknown policy " + target);
        if (!p.name().equals(h.policy())) return new Compliance(false, "labelled " + h.policy() + ", want " + p.name());
        for (Recipient r : h.recipients()) {
            if (!p.kem().equals(r.type())) return new Compliance(false, "recipient " + r.kid() + " uses " + r.type() + ", policy requires " + p.kem());
        }
        return new Compliance(true, "");
    }
}
