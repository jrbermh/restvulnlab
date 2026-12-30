package com.example.vulnlab;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

import java.nio.file.Files;
import java.nio.file.Path;

@SpringBootApplication
public class VulnLabApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnLabApplication.class, args);
    }

    /** Crea los ficheros de ejemplo usados por LFI y subida de ficheros. */
    @Bean
    ApplicationRunner seedFiles(@Value("${lab.data-dir}") String dataDir) {
        return args -> {
            Path root = Path.of(dataDir);
            Files.createDirectories(root.resolve("public"));
            Files.createDirectories(root.resolve("uploads"));
            Files.createDirectories(root.resolve("safe-uploads"));
            Files.writeString(root.resolve("public/welcome.txt"), "Fichero publico\n");
            Files.writeString(root.resolve("secret.txt"), "SECRETO-FICTICIO: no deberias leer esto\n");
        };
    }
}
