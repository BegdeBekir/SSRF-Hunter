package com.begdebekir.burp.ssrfhunter;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Pure logic: which parameters look like URLs and what to inject into them. */
public final class SsrfLogic {
    private SsrfLogic() {}

    static final Pattern NAME = Pattern.compile("(?i)^(.*[_-])?(url|uri|link|href|src|dest|destination|redirect|redirect_?ur[il]|return|return_?ur[il]|"
            + "returnto|return_to|next|continue|callback|callback_?url|webhook|hook|endpoint|target|proxy|fetch|load|image|img|"
            + "image_?url|avatar|icon|logo|feed|rss|host|domain|site|website|server|path|file|document|pdf|out|"
            + "goto|go|to|forward|navigation|reference|ref|u|imageurl|picture|preview|import|download|upload_?url|wsdl|xml_?url|"
            + "template_?url|uri_?template)([_-].*)?$");
    static final Pattern URLISH_VALUE = Pattern.compile("(?i)^(https?|ftp|gopher|file|dict|ldap|s3|ws|wss)(:|%3a)(//|%2f%2f)|^//|^(%2f){2}|^www\\.");
    static final Pattern HOSTISH_VALUE = Pattern.compile("(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:\\d+)?(/.*)?$");

    public enum Shape { URL, HOST, OTHER }

    public static Shape shape(String rawValue) {
        String v = decode(rawValue).trim();
        if (URLISH_VALUE.matcher(v).find()) return Shape.URL;
        if (HOSTISH_VALUE.matcher(v).matches() && v.contains(".") && !v.matches("[\\d.]+") && !v.matches("(?i).*\\.(png|jpe?g|gif|webp|css|js|mjs|svg|ico|html?|php|aspx?|jsp|pdf|txt|csv|json|xml|zip|gz|docx?|xlsx?|pptx?|mp[34]|exe|log|bak|map)$"))
            return Shape.HOST;
        return Shape.OTHER;
    }

    /** Is this parameter worth testing for SSRF / open redirect? */
    public static boolean candidate(String name, String rawValue) {
        return shape(rawValue) != Shape.OTHER || NAME.matcher(name == null ? "" : name).matches();
    }

    public record Variant(String label, String value) {}

    /** Payload values for one Collaborator/OAST host. */
    public static List<Variant> variants(String rawValue, String host) {
        List<Variant> out = new ArrayList<>();
        Shape s = shape(rawValue);
        out.add(new Variant("http URL", "http://" + host + "/"));
        if (s == Shape.HOST) out.add(new Variant("bare host", host));
        else out.add(new Variant("https URL", "https://" + host + "/"));
        return out;
    }

    /** Value used when only one request per insertion point is wanted. */
    public static String primary(String rawValue, String host) {
        return shape(rawValue) == Shape.HOST ? host : "http://" + host + "/";
    }

    public static final String[] HEADERS = {"Referer", "X-Forwarded-For", "X-Forwarded-Host", "True-Client-IP", "X-Real-IP",
            "X-Client-IP", "Forwarded", "Contact", "From", "X-Wap-Profile", "X-Original-URL", "X-Host", "CF-Connecting-IP"};

    public static String headerValue(String header, String host) {
        return switch (header) {
            case "Referer", "X-Wap-Profile", "X-Original-URL" -> "http://" + host + "/";
            case "Forwarded" -> "for=" + host + ";host=" + host;
            case "From", "Contact" -> "root@" + host;
            default -> host;
        };
    }

    /** Location header points at the injected value → open redirect. */
    public static boolean redirectsTo(String location, String host) {
        if (location == null) return false;
        String l = location.trim().toLowerCase();
        String h = host.toLowerCase();
        return l.startsWith("http://" + h) || l.startsWith("https://" + h) || l.startsWith("//" + h) || l.equals(h) || l.startsWith(h + "/");
    }

    static String decode(String v) {
        try {
            return URLDecoder.decode(v == null ? "" : v, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return v == null ? "" : v;
        }
    }
}
