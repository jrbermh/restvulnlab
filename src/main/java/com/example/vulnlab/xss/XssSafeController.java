package com.example.vulnlab.xss;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Cross-Site Scripting - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/xss")
public class XssSafeController {

    private final List<Comment> comments = new CopyOnWriteArrayList<>();

    // v1: codificacion HTML de salida
    @GetMapping(value = "/v1/safe", produces = "text/html")
    public String v1(@RequestParam String name) {
        return "<h1>Hola " + HtmlUtils.htmlEscape(name) + "</h1>";
    }

    // v2: codificar en lugar de filtrar
    @GetMapping(value = "/v2/safe", produces = "text/html")
    public String v2(@RequestHeader("User-Agent") String agent) {
        return String.format("<p>Navegador: %s</p>", HtmlUtils.htmlEscape(agent));
    }

    // v3: se almacena el dato en crudo y se codifica al pintar
    public record Comment(String author, String text) { }

    @PostMapping("/v3/safe")
    public void addComment(@RequestBody Comment comment) {
        comments.add(comment);
    }

    @GetMapping(value = "/v3/safe", produces = "text/html")
    public String listComments() {
        StringBuilder html = new StringBuilder("<ul>");
        for (Comment c : comments) {
            html.append("<li><b>").append(HtmlUtils.htmlEscape(String.valueOf(c.author())))
                .append("</b>: ").append(HtmlUtils.htmlEscape(String.valueOf(c.text()))).append("</li>");
        }
        return html.append("</ul>").toString();
    }

    // v4: codificacion especifica para cadenas JavaScript
    @GetMapping(value = "/v4/safe", produces = "text/html")
    public String v4(@CookieValue(value = "nick", defaultValue = "anon") String nick) {
        return "<!doctype html><html><body><script>var nick = '" + jsEscape(nick)
                + "'; document.title = nick;</script></body></html>";
    }

    private String jsEscape(String value) {
        StringBuilder out = new StringBuilder();
        for (char c : value.toCharArray()) {
            if (c < 128 && Character.isLetterOrDigit(c)) {
                out.append(c);
            } else {
                out.append('\\').append('u').append(String.format("%04x", (int) c));
            }
        }
        return out.toString();
    }
}
