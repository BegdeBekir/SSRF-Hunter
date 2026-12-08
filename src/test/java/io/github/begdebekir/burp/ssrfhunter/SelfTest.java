package io.github.begdebekir.burp.ssrfhunter;

import io.github.begdebekir.burp.test.T;

public class SelfTest {
    public static void main(String[] args) {
        T.eq("http URL value", SsrfLogic.Shape.URL, SsrfLogic.shape("https://example.com/a.png"));
        T.eq("encoded URL value", SsrfLogic.Shape.URL, SsrfLogic.shape("https%3A%2F%2Fexample.com%2F"));
        T.eq("protocol-relative", SsrfLogic.Shape.URL, SsrfLogic.shape("//cdn.example.com/x"));
        T.eq("bare host", SsrfLogic.Shape.HOST, SsrfLogic.shape("api.example.com"));
        T.eq("host with port", SsrfLogic.Shape.HOST, SsrfLogic.shape("internal.example.com:8080"));
        T.eq("filename is not a host", SsrfLogic.Shape.OTHER, SsrfLogic.shape("report.pdf"));
        T.eq("version number is not a host", SsrfLogic.Shape.OTHER, SsrfLogic.shape("1.2.3"));
        T.eq("plain word", SsrfLogic.Shape.OTHER, SsrfLogic.shape("hello"));

        T.check("name 'url' is a candidate", SsrfLogic.candidate("url", "x"));
        T.check("name 'redirect_uri' is a candidate", SsrfLogic.candidate("redirect_uri", "x"));
        T.check("name 'webhookUrl'-style suffix", SsrfLogic.candidate("image_url", "x"));
        T.check("name 'next' is a candidate", SsrfLogic.candidate("next", "/home"));
        T.check("URL value makes any name a candidate", SsrfLogic.candidate("q", "http://a.b/"));
        T.check("'username' is not a candidate", !SsrfLogic.candidate("username", "bob"));
        T.check("'id' is not a candidate", !SsrfLogic.candidate("id", "42"));

        T.eq("primary for URL", "http://x.oast.fun/", SsrfLogic.primary("https://a.com", "x.oast.fun"));
        T.eq("primary for host", "x.oast.fun", SsrfLogic.primary("a.com", "x.oast.fun"));
        T.eq("two variants", 2, SsrfLogic.variants("https://a.com", "h").size());

        T.check("redirect detected", SsrfLogic.redirectsTo("http://x.oast.fun/", "x.oast.fun"));
        T.check("protocol-relative redirect detected", SsrfLogic.redirectsTo("//x.oast.fun/a", "x.oast.fun"));
        T.check("same-site redirect ignored", !SsrfLogic.redirectsTo("https://a.com/?u=x.oast.fun", "x.oast.fun"));
        T.eq("Referer header value", "http://h/", SsrfLogic.headerValue("Referer", "h"));
        T.eq("From header value", "root@h", SsrfLogic.headerValue("From", "h"));

        var imds = SsrfLogic.bypassVariants("http://169.254.169.254/latest/meta-data/");
        T.eq("5 IMDS bypass spellings", 5, imds.size());
        T.check("IPv4-mapped IPv6 keeps the path", imds.get(0)[1].equals("http://[::ffff:a9fe:a9fe]/latest/meta-data/"));
        var redis = SsrfLogic.bypassVariants("gopher://127.0.0.1:6379/_INFO");
        T.check("loopback bypass keeps scheme and port", redis.get(0)[1].equals("gopher://127.1:6379/_INFO"));
        T.check("no variants for file URLs", SsrfLogic.bypassVariants("file:///etc/passwd").isEmpty());
        SsrfLogic.Internal gopher = SsrfLogic.INTERNAL.stream().filter(t -> t.label().startsWith("Redis via gopher")).findFirst().orElseThrow();
        T.check("Redis INFO output is a gopher hit", SsrfLogic.internalHit(gopher, "<p>preview</p>", "# Server redis_version:7.2.4 redis_mode:standalone") != null);
        T.check("no gopher hit when the baseline already shows it", SsrfLogic.internalHit(gopher, "redis_version:7", "redis_version:7") == null);
        T.done();
    }
}
