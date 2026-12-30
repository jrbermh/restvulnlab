package com.example.vulnlab.cwe78;

import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

/** OS Command Injection (CWE-78) - versiones VULNERABLES. Requiere /bin/sh. */
@RestController
@RequestMapping(value = "/api/cwe78", produces = "text/plain")
public class CommandVulnerableController {

    private final Map<String, String> profiles = new ConcurrentHashMap<>();

    // v1: query param concatenado en una shell
    @GetMapping("/v1/vuln")
    public String v1(@RequestParam String host) throws IOException {
        Process p = Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping -c 1 " + host});
        return output(p);
    }

    // v2: cabecera con lista negra incompleta (solo ';')
    @GetMapping("/v2/vuln")
    public String v2(@RequestHeader("X-Domain") String domain) throws IOException {
        String filtered = domain.replace(";", "");
        return run("nslookup " + filtered);
    }

    // v3: JSON -> construccion del comando en varios pasos
    public record ListRequest(String directory, boolean detailed) { }

    @PostMapping("/v3/vuln")
    public String v3(@RequestBody ListRequest request) throws IOException {
        StringBuilder command = new StringBuilder("ls ");
        if (request.detailed()) {
            command.append("-l ");
        }
        command.append('"').append(request.directory()).append('"');
        return run(command.toString());
    }

    // v4: valor almacenado y ejecutado despues mediante una estrategia (lambda)
    @PostMapping("/v4/vuln/{profile}")
    public void save(@PathVariable String profile, @RequestParam String message) {
        profiles.put(profile, message);
    }

    @GetMapping("/v4/vuln/{profile}")
    public String execute(@PathVariable String profile) throws IOException {
        UnaryOperator<String> builder = value -> String.join(" ", "echo", value);
        return run(builder.apply(profiles.getOrDefault(profile, "vacio")));
    }

    private String run(String command) throws IOException {
        return output(new ProcessBuilder("sh", "-c", command).redirectErrorStream(true).start());
    }

    private String output(Process process) throws IOException {
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }
}
