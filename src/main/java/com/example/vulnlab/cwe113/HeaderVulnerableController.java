package com.example.vulnlab.cwe113;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * HTTP Header Injection / Response Splitting (CWE-113) - versiones VULNERABLES.
 * v1-v3: Tomcat neutraliza o rechaza CR/LF en las respuestas, por lo que el fallo esta en el
 * codigo pero no es explotable en este contenedor. v4 si es explotable (peticion saliente).
 */
@RestController
@RequestMapping("/api/cwe113")
public class HeaderVulnerableController {

    // v1: query param copiado a una cabecera
    @GetMapping("/v1/vuln")
    public void v1(@RequestParam String lang, HttpServletResponse response) {
        response.setHeader("Content-Language", lang);
    }

    // v2: valor doblemente decodificado usado en una cookie
    @GetMapping("/v2/vuln")
    public void v2(@RequestParam String theme, HttpServletResponse response) {
        String decoded = URLDecoder.decode(theme, StandardCharsets.UTF_8);
        response.addCookie(new Cookie("theme", decoded));
    }

    // v3: nombre de fichero del JSON en Content-Disposition
    public record Download(Map<String, String> metadata) { }

    @PostMapping("/v3/vuln")
    public void v3(@RequestBody Download download, HttpServletResponse response) throws IOException {
        String filename = download.metadata().getOrDefault("filename", "informe.txt");
        response.addHeader("Content-Disposition", "attachment; filename=" + filename);
        response.getWriter().write("informe");
    }

    // v4: peticion HTTP construida a mano; el valor con CRLF anade cabeceras reales
    @PostMapping("/v4/vuln")
    public String v4(@RequestParam String tenant, HttpServletRequest request) throws IOException {
        return send(request.getLocalPort(), build(tenant));
    }

    private String build(String tenant) {
        return "GET /internal/echo HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "X-Tenant: " + tenant + "\r\n"
                + "Connection: close\r\n\r\n";
    }

    private String send(int port, String message) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(3000);
            OutputStream out = socket.getOutputStream();
            out.write(message.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
