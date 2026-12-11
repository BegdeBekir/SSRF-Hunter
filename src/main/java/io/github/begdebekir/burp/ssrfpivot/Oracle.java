package io.github.begdebekir.burp.ssrfpivot;

import io.github.begdebekir.burp.common.Similarity;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The response oracle. Three baselines teach it how the application reports the outcome of a fetch: a target known to
 * be reachable (the Collaborator URL that was just confirmed), a definitely closed port on that same external host,
 * and a host that can never resolve ({@code .invalid}). Every later probe is classified against them (status, body
 * similarity with the target URL removed, timing), so the verdict comes from the application's own behaviour rather
 * than from a fixed list of error strings.
 */
final class Oracle {
    enum Reach { REACHABLE, CLOSED, FILTERED, UNKNOWN }

    /** A probe response reduced to what the oracle compares; {@code body} is already normalised. */
    record Sample(int status, String body, long ms) {}

    /** The classification of one probe. {@code appFilter}: the application's URL filter refused the target. */
    record Outcome(Reach reach, String note, boolean appFilter) {
        String label() {
            return reach.name() + (appFilter ? " (app filter)" : "") + (note == null || note.isEmpty() ? "" : " · " + note);
        }
    }

    static final double SIMILAR = 0.90;
    private static final Pattern FILTER_WORDS = Pattern.compile("(?i)not\\s+allowed|disallowed|\\bblocked\\b|forbidden|"
            + "access\\s+denied|\\bdenied\\b|not\\s+permitted|blacklist|denylist|deny-list|allowlist|allow-list|whitelist|"
            + "invalid\\s+url|unsafe\\s+url|url\\s+rejected|host\\s+is\\s+not|refused\\s+to\\s+fetch|prohibited");

    final Sample success;
    final Sample closed;      // null when the closed-port baseline looked like a filter response
    final Sample unresolved;  // null when the invalid-host baseline looked like a filter response
    final List<Sample> filters = new ArrayList<>();
    final boolean blind;
    final long timeoutMs;

    Oracle(Sample success, Sample closedPort, Sample invalidHost) {
        this.success = success;
        Sample c = closedPort, u = invalidHost;
        if (c != null && filterLike(c)) { filters.add(c); c = null; }
        if (u != null && filterLike(u)) { filters.add(u); u = null; }
        this.closed = c;
        this.unresolved = u;
        boolean b = success == null;
        if (!b && c != null && same(success, c)) b = true;
        if (!b && c == null && u != null && same(success, u)) b = true;
        this.blind = b;
        long max = 0;
        for (Sample s : new Sample[]{success, closedPort, invalidHost}) if (s != null) max = Math.max(max, s.ms());
        this.timeoutMs = Math.max(1000, 4 * max + 500);
    }

    /** What the baselines taught, for the results table. */
    String describe() {
        if (blind) return "BLIND · the application answers a successful and a failed fetch the same way";
        return "success = " + sig(success) + "; closed = " + (closed == null ? "(filtered)" : sig(closed))
                + "; unresolvable = " + (unresolved == null ? "(filtered)" : sig(unresolved)) + "; timeout ≥ " + timeoutMs + " ms";
    }

    private static String sig(Sample s) {
        return s.status() + "/" + s.body().length() + "b";
    }

    /** Classifies one probe. Responses recognised as filter responses are remembered so later ones match them too. */
    Outcome classify(Sample p) {
        if (p == null) return new Outcome(Reach.UNKNOWN, "no response from the application", false);
        if (blind) return new Outcome(Reach.UNKNOWN, "the application's response does not reveal the fetch outcome", false);
        if (closed != null && same(p, closed)) return new Outcome(Reach.CLOSED, "same response as the closed-port baseline", false);
        for (Sample f : filters)
            if (same(p, f)) return new Outcome(Reach.FILTERED, "same response as a refused URL", true);
        if (unresolved != null && same(p, unresolved))
            return new Outcome(Reach.UNKNOWN, "same response as an unresolvable host (no route or name not resolved)", false);
        if (filterLike(p)) {
            filters.add(p);
            return new Outcome(Reach.FILTERED, "the application says the URL is not allowed", true);
        }
        if (p.ms() >= timeoutMs) return new Outcome(Reach.FILTERED, "no answer within " + timeoutMs + " ms (timeout: dropped on the network?)", false);
        if (same(p, success)) return new Outcome(Reach.REACHABLE, "same response as the successful Collaborator fetch", false);
        if (p.status() >= 200 && p.status() < 300) return new Outcome(Reach.REACHABLE, "2xx with content unlike every error baseline", false);
        return new Outcome(Reach.UNKNOWN, "unrecognised response (status " + p.status() + ")", false);
    }

    static boolean same(Sample a, Sample b) {
        return a != null && b != null && Similarity.samePage(a.status(), a.body(), b.status(), b.body(), SIMILAR);
    }

    /** A 4xx response, or any error-status response whose text says the URL is refused by policy. */
    static boolean filterLike(Sample s) {
        if (s == null) return false;
        boolean words = FILTER_WORDS.matcher(s.body()).find();
        if (s.status() == 403) return true;
        return words && (s.status() >= 400 || s.status() < 200 || s.body().length() < 2000);
    }

    /** Removes every spelling of the probed URL / host from a body so that echoed targets do not make pages differ. */
    static String normalize(String body, String url, String host, String hostPort) {
        if (body == null) return "";
        String out = body;
        List<String> needles = new ArrayList<>();
        if (url != null) {
            needles.add(url);
            needles.add(url.replace("/", "\\/"));
            needles.add(URLEncoder.encode(url, StandardCharsets.UTF_8));
            needles.add(URLEncoder.encode(url, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT));
        }
        if (hostPort != null) needles.add(hostPort);
        if (host != null) needles.add(host);
        for (String n : needles) if (n != null && n.length() >= 3) out = out.replace(n, "§");
        return out;
    }
}
