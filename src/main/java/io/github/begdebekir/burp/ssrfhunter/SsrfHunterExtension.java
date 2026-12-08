package io.github.begdebekir.burp.ssrfhunter;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.InteractionFilter;
import burp.api.montoya.collaborator.InteractionType;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** SSRF Hunter — blind SSRF and open redirect detection with Burp Collaborator (or your own OAST domain). */
public class SsrfHunterExtension implements BurpExtension {
    static final String NAME = "SSRF Hunter";
    static final String BG = "Server-side request forgery (SSRF) lets an attacker make the server send requests to arbitrary hosts: internal services, "
            + "cloud metadata endpoints (169.254.169.254) or other systems behind the firewall.";
    static final String FIX = "Do not fetch user-supplied URLs. If unavoidable, resolve the host and allow only an explicit list of destinations, block "
            + "private/link-local ranges after DNS resolution, disable redirects and unused URL schemes.";
    static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    /** A payload we sent and are waiting to hear back from. */
    record Pending(String id, String host, String where, HttpRequestResponse base, HttpRequestResponse attack, int[] reported) {}

    private MontoyaApi api;
    private ExecutorService pool;
    private ScheduledExecutorService poller;
    private volatile CollaboratorClient client;
    private volatile String collabError;
    /** Payloads still waiting for an interaction; oldest dropped past MAX_PENDING (messages are kept in temp files). */
    private static final int MAX_PENDING = 20000;
    private final Map<String, Pending> pending = java.util.Collections.synchronizedMap(new java.util.LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Pending> e) {
            return size() > MAX_PENDING;
        }
    });
    private ResultsTable sent;
    private ResultsTable hits;
    private JTextField customDomain;
    private JCheckBox onlyCandidates;
    private JCheckBox renderers;
    private JLabel status;
    private final AtomicInteger n1 = new AtomicInteger();
    private final AtomicInteger n2 = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "ssrfhunter", 3);
        try {
            client = api.collaborator().createClient();
        } catch (Exception e) {
            collabError = e.getMessage() == null ? e.toString() : e.getMessage();
        }
        poller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ssrfhunter-poller");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(this::poll, 10, 15, TimeUnit.SECONDS);
        api.extension().registerUnloadingHandler(poller::shutdownNow);
        api.scanner().registerActiveScanCheck(new ParamCheck(), ScanCheckType.PER_INSERTION_POINT);
        api.scanner().registerActiveScanCheck(new HeaderCheck(), ScanCheckType.PER_HOST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded. Collaborator: " + (client != null ? "available" : "NOT available (" + collabError + ")"));
    }

    private JComponent buildUi() {
        customDomain = new JTextField(Ui.pref(api, "ssrf.domain", ""), 28);
        onlyCandidates = new JCheckBox("Active scan: only URL-like parameters", Ui.prefBool(api, "ssrf.only", true));
        renderers = new JCheckBox("Active scan: HTML into text parameters (PDF / headless renderers)", Ui.prefBool(api, "ssrf.renderers", true));
        renderers.addActionListener(e -> Ui.savePrefBool(api, "ssrf.renderers", renderers.isSelected()));
        onlyCandidates.addActionListener(e -> Ui.savePrefBool(api, "ssrf.only", onlyCandidates.isSelected()));
        status = new JLabel(client != null ? "Burp Collaborator: ready (polling every 15 s)"
                : "<html><font color='#d08000'>Burp Collaborator not available</font> — set your own OAST domain (interactsh, etc.) and watch it for hits.</html>");
        JButton save = Ui.button("Save", e -> Ui.savePref(api, "ssrf.domain", customDomain.getText().trim()));
        JButton pollNow = Ui.button("Poll now", e -> Workers.run(api, pool, this::poll));
        sent = new ResultsTable(api, new String[]{"#", "Time", "Injected into", "URL", "OAST host"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
        sent.persistIn("sent");
        sent.setColumnWidths(40, 70, 200, 420, 300);
        hits = new ResultsTable(api, new String[]{"#", "Time", "Type", "From IP", "Injected into", "URL", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        hits.persistIn("hits");
        hits.setColumnWidths(40, 70, 60, 120, 200, 380, 300);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Interactions", hits);
        tabs.addTab("Sent payloads", sent);
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("SSRF Hunter — blind SSRF & open redirect",
                "Right-click a request → <b>SSRF Hunter</b> to inject out-of-band payloads into URL-like parameters, every parameter, or headers. "
                        + "Interactions (DNS/HTTP/SMTP) arriving later are matched back to the exact request and reported as issues."), BorderLayout.NORTH);
        top.add(Ui.stack(Ui.row(new JLabel("Custom OAST domain (optional, overrides Collaborator):"), customDomain, save, pollNow),
                Ui.row(onlyCandidates, renderers, status)), BorderLayout.SOUTH);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    // ------------------------------------------------------------- payloads

    private String custom() {
        return customDomain == null ? Ui.pref(api, "ssrf.domain", "").trim() : customDomain.getText().trim();
    }

    /** New OAST host for this injection; registered as pending. Returns null if no OAST is available. */
    private Pending newPayload(String where, HttpRequestResponse base) {
        String dom = custom();
        if (!dom.isEmpty()) {
            String id = Text.rand(10);
            return new Pending(id, id + "." + dom, where, base, null, new int[]{0});
        }
        if (client == null) return null;
        try {
            CollaboratorPayload p = client.generatePayload();
            return new Pending(p.id().toString(), p.toString(), where, base, null, new int[]{0});
        } catch (Exception e) {
            collabError = e.toString();
            return null;
        }
    }

    private Pending track(Pending p, HttpRequestResponse attack) {
        Pending full = new Pending(p.id(), p.host(), p.where(), onDisk(p.base()), onDisk(attack), p.reported());
        pending.put(p.id(), full);
        sent.add(new Object[]{n1.incrementAndGet(), LocalTime.now().format(TIME), p.where(), Text.truncate(p.base().request().url(), 160), p.host()},
                null, "Attack", attack);
        return full;
    }

    private static HttpRequestResponse onDisk(HttpRequestResponse rr) {
        if (rr == null) return null;
        try {
            return rr.copyToTempFile();
        } catch (Throwable t) {
            return rr;
        }
    }

    // -------------------------------------------------------------- polling

    private void poll() {
        if (client == null || pending.isEmpty()) return;
        try {
            for (Interaction i : client.getAllInteractions()) handle(i);
        } catch (Exception e) {
            api.logging().logToError("SSRF Hunter poll failed: " + e);
        }
    }

    private List<AuditIssue> pollFor(Pending p, int attempts) {
        List<AuditIssue> out = new ArrayList<>();
        if (client == null || !custom().isEmpty()) return out;
        for (int a = 0; a < attempts && out.isEmpty(); a++) {
            Workers.sleep(1500);
            try {
                for (Interaction i : client.getInteractions(InteractionFilter.interactionPayloadFilter(p.host()))) {
                    AuditIssue is = handle(i);
                    if (is != null) out.add(is);
                }
            } catch (Exception e) {
                return out;
            }
        }
        return out;
    }

    /** Records an interaction; returns an issue the first time a payload fires (and also adds it to the site map when late). */
    private synchronized AuditIssue handle(Interaction i) {
        Pending p = pending.get(i.id().toString());
        if (p == null) return null;
        String detail = i.dnsDetails().map(d -> "DNS " + d.queryType()).orElse("")
                + i.httpDetails().map(h -> Text.truncate(h.requestResponse().request().toString().split("\r?\n")[0], 120)).orElse("")
                + i.smtpDetails().map(s -> "SMTP " + s.protocol()).orElse("");
        hits.add(new Object[]{n2.incrementAndGet(), i.timeStamp().toLocalTime().format(TIME), i.type().name(), String.valueOf(i.clientIp().getHostAddress()),
                p.where(), Text.truncate(p.base().request().url(), 160), detail}, i.type() == InteractionType.HTTP ? ResultsTable.RED : ResultsTable.ORANGE,
                "Attack", p.attack());
        boolean http = i.type() == InteractionType.HTTP;
        int level = http ? 2 : 1;               // report DNS once, and upgrade once to HTTP
        if (p.reported()[0] >= level) return null;
        p.reported()[0] = level;
        AuditIssue issue = Issues.issue(http ? "Server-side request forgery (out-of-band, " + p.where() + ")" : "External service interaction (DNS, " + p.where() + ")",
                "The payload host " + Issues.code(p.host()) + " was injected into <b>" + Text.html(p.where()) + "</b> and the server made a <b>"
                        + i.type().name() + "</b> interaction with it from " + Issues.code(i.clientIp().getHostAddress()) + " at " + i.timeStamp() + ".<br>"
                        + (p.where().contains("HTML renderer") ? (http
                        ? "The value was rendered as HTML on the server (PDF generator, headless browser, link preview or HTML e-mail), which loaded a resource from the payload host. "
                        + "Point <code>&lt;iframe src&gt;</code> or <code>&lt;link href&gt;</code> at internal URLs, <code>http://169.254.169.254/latest/meta-data/</code> or <code>file:///etc/passwd</code> "
                        + "and read the result in the generated document; JavaScript in the renderer can exfiltrate it. "
                        : "The payload host was resolved after the value was rendered as HTML on the server. ") : "")
                        + (http ? "The application fetches attacker-controlled URLs. Try internal targets such as <code>http://169.254.169.254/latest/meta-data/</code>, <code>http://localhost:port/</code> and other schemes."
                        : "Only DNS was observed: the host name is resolved (maybe by a firewall or a later processing step). Test whether HTTP to internal hosts is possible."),
                FIX, BG, p.base(), http ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM,
                http ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM, Issues.markRequest(p.attack(), p.host()));
        try {
            api.siteMap().add(issue);
        } catch (Exception ignored) {
            // Community edition
        }
        return null; // reported through the site map so late hits are not lost; scanner result stays empty to avoid duplicates
    }

    // ------------------------------------------------------- active checks

    private final class ParamCheck implements ActiveScanCheck {
        @Override public String checkName() { return "SSRF Hunter parameters"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            List<AuditIssue> issues = new ArrayList<>();
            String value = ip.baseValue();
            if (!SsrfLogic.candidate(ip.name(), value) && (renderers == null || renderers.isSelected()) && SsrfLogic.textual(ip.name(), value)) {
                Pending rp = newPayload("parameter " + ip.name() + " (HTML renderer)", base);
                if (rp != null) {
                    HttpRequestResponse rr = Net.send(http, ip.buildHttpRequestWithPayload(ByteArray.byteArray(SsrfLogic.rendererPayload(rp.host()))));
                    if (rr != null) issues.addAll(pollFor(track(rp, rr), 2));
                }
            }
            if (onlyCandidates != null && onlyCandidates.isSelected() && !SsrfLogic.candidate(ip.name(), value)) return AuditResult.auditResult(issues);
            Pending p = newPayload("parameter " + ip.name(), base);
            if (p == null) return AuditResult.auditResult();
            String payload = SsrfLogic.primary(value, p.host());
            HttpRequestResponse rr = Net.send(http, ip.buildHttpRequestWithPayload(ByteArray.byteArray(payload)));
            if (rr == null) return AuditResult.auditResult();
            Pending full = track(p, rr);
            String loc = rr.response().headerValue("Location");
            if (SsrfLogic.redirectsTo(loc, p.host())) issues.add(openRedirect(base, rr, ip.name(), loc, p.host()));
            issues.addAll(pollFor(full, 2));
            if (SsrfLogic.candidate(ip.name(), value))
                issues.addAll(probeInternal(base, "parameter " + ip.name(), v -> ip.buildHttpRequestWithPayload(ByteArray.byteArray(v)), http, null));
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private final class HeaderCheck implements ActiveScanCheck {
        @Override public String checkName() { return "SSRF Hunter headers"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            testHeaders(base, http);
            return AuditResult.auditResult();
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    AuditIssue openRedirect(HttpRequestResponse base, HttpRequestResponse rr, String param, String loc, String host) {
        return Issues.issue("Open redirect (" + param + ")",
                "Setting " + Issues.code(param) + " to an external URL makes the application redirect to it: " + Issues.code(loc)
                        + "<br>Open redirects are used for phishing and to bypass SSRF / OAuth redirect_uri allow-lists.",
                "Redirect only to relative paths or an allow-list of destinations.",
                "Open redirection vulnerabilities let attackers send users to arbitrary sites through a trusted domain.",
                base, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, Issues.mark(rr, host, loc));
    }

    void testHeaders(HttpRequestResponse base, Http http) {
        HttpRequest req = base.request();
        for (String h : SsrfLogic.HEADERS) {
            Pending p = newPayload("header " + h, base);
            if (p == null) return;
            HttpRequestResponse rr = Net.send(http, Net.setHeader(req, h, SsrfLogic.headerValue(h, p.host())));
            if (rr != null) track(p, rr);
        }
    }

    /** Free-text parameters get HTML that server-side renderers load (img / link / iframe / Markdown image). */
    void testRenderers(HttpRequestResponse base) {
        HttpRequest req = base.request();
        int count = 0;
        for (ParsedHttpParameter param : Net.injectable(req, false)) {
            if (!SsrfLogic.textual(param.name(), param.value())) continue;
            Pending p = newPayload("parameter " + param.name() + " (HTML renderer)", base);
            if (p == null) {
                noOast();
                return;
            }
            HttpRequestResponse rr = Net.send(api, Net.withParamValue(req, param, SsrfLogic.rendererPayload(p.host())));
            if (rr == null) continue;
            track(p, rr);
            count++;
        }
        api.logging().logToOutput("SSRF Hunter: " + count + " HTML renderer payloads sent for " + req.url());
    }

    void testParams(HttpRequestResponse base, boolean all) {
        HttpRequest req = base.request();
        int count = 0;
        for (ParsedHttpParameter param : Net.injectable(req, false)) {
            if (!all && !SsrfLogic.candidate(param.name(), param.value())) continue;
            for (SsrfLogic.Variant v : SsrfLogic.variants(param.value(), "{HOST}")) {
                Pending p = newPayload("parameter " + param.name() + " (" + v.label() + ")", base);
                if (p == null) {
                    noOast();
                    return;
                }
                HttpRequestResponse rr = Net.send(api, Net.withParamValue(req, param, v.value().replace("{HOST}", p.host())));
                if (rr == null) continue;
                track(p, rr);
                count++;
                String loc = rr.response().headerValue("Location");
                if (SsrfLogic.redirectsTo(loc, p.host())) {
                    try {
                        api.siteMap().add(openRedirect(base, rr, param.name(), loc, p.host()));
                    } catch (Exception ignored) {
                        // Community edition
                    }
                    hits.add(new Object[]{n2.incrementAndGet(), LocalTime.now().format(TIME), "REDIRECT", "-", "parameter " + param.name(),
                            Text.truncate(req.url(), 160), "Location: " + loc}, ResultsTable.ORANGE, "Attack", rr);
                }
            }
        }
        api.logging().logToOutput("SSRF Hunter: " + count + " payloads sent for " + req.url());
    }

    /**
     * In-band SSRF: point the parameter at internal targets (cloud metadata, local files, local services) and look for their
     * unmistakable content in the response. Needs no Collaborator, so it also works in Community and on egress-filtered networks.
     */
    List<AuditIssue> probeInternal(HttpRequestResponse base, String where, java.util.function.Function<String, HttpRequest> build, Http http, List<String> summary) {
        List<AuditIssue> out = new ArrayList<>();
        String baseline = Net.body(base);
        for (SsrfLogic.Internal t : SsrfLogic.INTERNAL) {
            // The plain address first; if it is not fetched, the deny-list bypass spellings of the same host.
            List<String[]> attempts = new ArrayList<>();
            attempts.add(new String[]{null, t.url()});
            attempts.addAll(SsrfLogic.bypassVariants(t.url()));
            for (String[] a : attempts) {
                String url = a[1];
                HttpRequestResponse rr = Net.send(http, build.apply(url));
                if (rr == null) continue;
                String hit = SsrfLogic.internalHit(t, baseline, Net.body(rr));
                if (hit == null) continue;
                String label = t.label() + (a[0] == null ? "" : ", filter bypass: " + a[0]);
                if (summary != null) summary.add(label);
                boolean smuggling = url.startsWith("gopher:") || url.startsWith("dict:");
                AuditIssue issue = Issues.issue("Server-side request forgery (in-band: " + label + ")",
                        "Setting <b>" + Text.html(where) + "</b> to " + Issues.code(url) + " made the server fetch it and return its content: "
                                + Issues.code(Text.truncate(hit, 120)) + "<br>The response body of the internal resource is reflected to the attacker"
                                + (url.startsWith("file:") ? " — arbitrary local files can be read."
                                : smuggling ? " — the fetcher speaks <b>raw TCP</b> through the " + Issues.code(url.substring(0, url.indexOf(':'))) + " scheme, so internal "
                                + "services such as Redis or Memcached can be sent arbitrary commands (often remote code execution)."
                                : " — internal services and cloud credentials are reachable.")
                                + (a[0] == null ? "" : "<br>The plain address " + Issues.code(t.url()) + " was not fetched, but the alternative spelling (<b>"
                                + Text.html(a[0]) + "</b>) was: the application relies on a deny-list that does not normalise hosts."),
                        FIX + (a[0] == null ? "" : " Resolve the host and check the resulting IP address (after redirects) instead of matching strings.")
                                + (smuggling ? " Allow only the http and https schemes." : ""),
                        BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN, Issues.mark(rr, url, hit));
                out.add(issue);
                hits.add(new Object[]{n2.incrementAndGet(), LocalTime.now().format(TIME), "IN-BAND", "-", where + " → " + label,
                        Text.truncate(rr.request().url(), 160), Text.truncate(hit, 80)}, ResultsTable.RED, "Attack", rr);
                break;
            }
        }
        return out;
    }

    void testInternal(HttpRequestResponse base, boolean all) {
        HttpRequest req = base.request();
        List<String> found = new ArrayList<>();
        int params = 0;
        for (ParsedHttpParameter param : Net.injectable(req, false)) {
            if (!all && !SsrfLogic.candidate(param.name(), param.value())) continue;
            params++;
            for (AuditIssue i : probeInternal(base, "parameter " + param.name(), v -> Net.withParamValue(req, param, v), api.http(), found)) {
                try {
                    api.siteMap().add(i);
                } catch (Exception ignored) {
                    // Community edition
                }
            }
        }
        api.logging().logToOutput("SSRF Hunter: in-band probes on " + params + " parameter(s) of " + req.url() + " → "
                + (found.isEmpty() ? "nothing returned" : String.join(", ", found)));
    }

    private void noOast() {
        Ui.later(() -> JOptionPane.showMessageDialog(Ui.frame(api),
                "Burp Collaborator is not available (" + collabError + ").\nSet a custom OAST domain in the SSRF Hunter tab.", NAME, JOptionPane.WARNING_MESSAGE));
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            Map<String, Runnable> actions = new LinkedHashMap<>();
            actions.put("SSRF Hunter: inject into URL-like parameters", () -> sel.forEach(rr -> Workers.run(api, pool, () -> testParams(rr, false))));
            actions.put("SSRF Hunter: inject into ALL parameters", () -> sel.forEach(rr -> Workers.run(api, pool, () -> testParams(rr, true))));
            actions.put("SSRF Hunter: inject HTML into text parameters (PDF / headless-browser renderers)",
                    () -> sel.forEach(rr -> Workers.run(api, pool, () -> testRenderers(rr))));
            actions.put("SSRF Hunter: probe internal targets in URL-like parameters (in-band, no Collaborator)",
                    () -> sel.forEach(rr -> Workers.run(api, pool, () -> testInternal(rr, false))));
            actions.put("SSRF Hunter: inject into headers (" + SsrfLogic.HEADERS.length + ")",
                    () -> sel.forEach(rr -> Workers.run(api, pool, () -> testHeaders(rr, api.http()))));
            List<Component> items = new ArrayList<>();
            for (Map.Entry<String, Runnable> e : actions.entrySet()) {
                JMenuItem it = new JMenuItem(e.getKey());
                it.addActionListener(a -> e.getValue().run());
                items.add(it);
            }
            return items;
        }
    }
}
