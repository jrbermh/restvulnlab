package com.example.vulnlab.cwe113;

import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.*;

/** Servicio "interno" que muestra las cabeceras recibidas (usado por CWE-113 v4). */
@RestController
public class EchoController {

    @GetMapping(value = "/internal/echo", produces = "text/plain")
    public String echo(@RequestHeader HttpHeaders headers) {
        StringBuilder out = new StringBuilder();
        headers.forEach((name, values) -> out.append(name).append(": ").append(values).append('\n'));
        return out.toString();
    }
}
