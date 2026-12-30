package com.example.vulnlab.xss;

import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Cross-Site Scripting (CWE-79) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/xss")
public class XssVulnerableController {

    private final List<String> comments = new CopyOnWriteArrayList<>();

    // v1: reflejado desde query param
    @GetMapping(value = "/v1/vuln", produces = "text/html")
    public String v1(@RequestParam String name) {
        return "<h1>Hola " + name + "</h1>";
    }

    // v2: cabecera con filtro ingenuo (solo quita <script>)
    @GetMapping(value = "/v2/vuln", produces = "text/html")
    public String v2(@RequestHeader("User-Agent") String agent) {
        String cleaned = agent.replace("<script>", "").replace("</script>", "");
        return String.format("<p>Navegador: %s</p>", cleaned);
    }

    // v3: almacenado
    public record Comment(String author, String text) { }

    @PostMapping("/v3/vuln")
    public void addComment(@RequestBody Comment comment) {
        comments.add("<li><b>" + comment.author() + "</b>: " + comment.text() + "</li>");
    }

    @GetMapping(value = "/v3/vuln", produces = "text/html")
    public String listComments() {
        return "<ul>" + String.join("", comments) + "</ul>";
    }

    // v4: cookie insertada en contexto JavaScript; escapa HTML basico pero no comillas
    @GetMapping(value = "/v4/vuln", produces = "text/html")
    public String v4(@CookieValue(value = "nick", defaultValue = "anon") String nick) {
        return page(script(sanitize(nick)));
    }

    private String sanitize(String value) {
        return value.replace("<", "&lt;").replace(">", "&gt;");
    }

    private String script(String value) {
        return "<script>var nick = '" + value + "'; document.title = nick;</script>";
    }

    private String page(String body) {
        return "<!doctype html><html><body>" + body + "</body></html>";
    }
}
